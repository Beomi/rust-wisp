use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::{header, HeaderValue, StatusCode};
use tracing::{debug, error, info, warn};

use crate::config::ServerConfig;
use crate::mux;

/// Bind to `config.bind_addr` and serve incoming Wisp WebSocket connections.
pub async fn run(config: ServerConfig) -> std::io::Result<()> {
    let listener = TcpListener::bind(config.bind_addr).await?;
    let local_addr = listener.local_addr()?;
    info!(%local_addr, path = %config.ws_path, udp = config.allow_udp, "Wisp server listening");
    serve(listener, config).await
}

/// Serve incoming Wisp WebSocket connections on an already-bound `TcpListener`.
pub async fn serve(listener: TcpListener, config: ServerConfig) -> std::io::Result<()> {
    let config = Arc::new(config);

    loop {
        let (tcp_stream, peer_addr) = match listener.accept().await {
            Ok(conn) => conn,
            Err(err) => {
                error!(%err, "Failed to accept TCP connection");
                continue;
            }
        };

        let _ = tcp_stream.set_nodelay(true);
        let cfg = Arc::clone(&config);

        tokio::spawn(async move {
            let is_v2 = Arc::new(AtomicBool::new(false));
            let is_v2_cb = Arc::clone(&is_v2);
            let expected_path = cfg.ws_path.clone();

            let callback = move |req: &Request, mut resp: Response| -> Result<Response, ErrorResponse> {
                let req_path = req.uri().path();
                if expected_path != "/" && !req_path.starts_with(&expected_path) {
                    let mut err_resp = ErrorResponse::new(Some("Not Found".to_string()));
                    *err_resp.status_mut() = StatusCode::NOT_FOUND;
                    return Err(err_resp);
                }

                // Per Wisp v2 spec, presence of `Sec-WebSocket-Protocol` triggers Wisp v2 handshake.
                if let Some(proto_hdr) = req.headers().get(header::SEC_WEBSOCKET_PROTOCOL) {
                    if let Ok(proto_str) = proto_hdr.to_str() {
                        if let Some(first_proto) = proto_str
                            .split(',')
                            .map(str::trim)
                            .find(|s| !s.is_empty())
                        {
                            if let Ok(val) = HeaderValue::from_str(first_proto) {
                                resp.headers_mut()
                                    .insert(header::SEC_WEBSOCKET_PROTOCOL, val);
                                is_v2_cb.store(true, Ordering::Relaxed);
                            }
                        }
                    }
                }

                Ok(resp)
            };

            match accept_hdr_async(tcp_stream, callback).await {
                Ok(ws_stream) => {
                    let v2 = is_v2.load(Ordering::Relaxed);
                    debug!(%peer_addr, v2, "WebSocket handshake completed");
                    mux::handle_connection(ws_stream, peer_addr, v2, cfg).await;
                }
                Err(err) => {
                    warn!(%peer_addr, %err, "WebSocket handshake failed");
                }
            }
        });
    }
}
