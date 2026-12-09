use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use tracing::{debug, info, warn};

use crate::config::{is_private_ip, ServerConfig};
use crate::protocol::{
    CloseReason, Extension, Packet, PacketPayload, StreamType, WISP_V2_MAJOR, WISP_V2_MINOR,
};

const TCP_READ_BUF_SIZE: usize = 16 * 1024;
const UDP_READ_BUF_SIZE: usize = 65_535;
const UDP_CHANNEL_CAPACITY: usize = 256;
const OUTBOUND_CHANNEL_CAPACITY: usize = 512;

struct StreamEntry {
    stream_type: StreamType,
    tx: mpsc::Sender<Bytes>,
    buffer_remaining: Arc<AtomicU32>,
}

/// Drive a single WebSocket connection speaking Wisp v1 or v2.
pub async fn handle_connection<S>(
    ws_stream: WebSocketStream<S>,
    peer_addr: SocketAddr,
    is_v2: bool,
    config: Arc<ServerConfig>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut ws_sink, mut ws_source) = ws_stream.split();
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<Packet>(OUTBOUND_CHANNEL_CAPACITY);

    // Dedicated writer task so stream tasks never contend on the WebSocket sink.
    let writer_task = tokio::spawn(async move {
        while let Some(pkt) = outbound_rx.recv().await {
            let encoded = pkt.encode();
            if let Err(err) = ws_sink.send(Message::Binary(encoded)).await {
                debug!(%peer_addr, %err, "WebSocket send error");
                break;
            }
        }
        let _ = ws_sink.close().await;
    });

    // Perform Wisp v2 or v1 opening handshake.
    if is_v2 {
        let mut extensions = Vec::new();
        if config.allow_udp {
            extensions.push(Extension::udp());
        }
        if let Some(motd) = &config.motd {
            extensions.push(Extension::motd(motd.clone()));
        }

        let server_info = Packet::info(WISP_V2_MAJOR, WISP_V2_MINOR, extensions);
        if outbound_tx.send(server_info).await.is_err() {
            writer_task.abort();
            return;
        }

        // Wait for client's INFO packet.
        let handshake_ok = loop {
            match ws_source.next().await {
                Some(Ok(Message::Binary(data))) => match Packet::decode(data) {
                    Ok(Packet {
                        stream_id: 0,
                        payload:
                            PacketPayload::Info {
                                major_version,
                                minor_version,
                                extensions,
                            },
                    }) => {
                        debug!(
                            %peer_addr,
                            major_version,
                            minor_version,
                            ext_count = extensions.len(),
                            "Received Wisp v2 client INFO"
                        );
                        if major_version != WISP_V2_MAJOR {
                            let _ = outbound_tx
                                .send(Packet::close(0, CloseReason::IncompatibleExtensions))
                                .await;
                            break false;
                        }
                        break true;
                    }
                    Ok(Packet {
                        stream_id: 0,
                        payload: PacketPayload::Close { reason },
                    }) => {
                        debug!(%peer_addr, ?reason, "Client closed during v2 handshake");
                        break false;
                    }
                    Ok(_) | Err(_) => {
                        let _ = outbound_tx
                            .send(Packet::close(0, CloseReason::ServerInvalidInfo))
                            .await;
                        break false;
                    }
                },
                Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => continue,
                _ => break false,
            }
        };

        if !handshake_ok {
            drop(outbound_tx);
            let _ = writer_task.await;
            return;
        }
    }

    // Send initial CONTINUE on stream 0 advertising initial per-stream buffer size.
    if outbound_tx
        .send(Packet::continue_pkt(0, config.buffer_size))
        .await
        .is_err()
    {
        writer_task.abort();
        return;
    }

    info!(%peer_addr, version = if is_v2 { "v2" } else { "v1" }, "Wisp session established");

    let mut streams: HashMap<u32, StreamEntry> = HashMap::new();
    let (cleanup_tx, mut cleanup_rx) = mpsc::unbounded_channel::<u32>();

    loop {
        tokio::select! {
            Some(closed_id) = cleanup_rx.recv() => {
                streams.remove(&closed_id);
            }
            maybe_msg = ws_source.next() => {
                let Some(msg_res) = maybe_msg else {
                    break;
                };
                match msg_res {
                    Ok(Message::Binary(data)) => {
                        let pkt = match Packet::decode(data) {
                            Ok(p) => p,
                            Err(err) => {
                                warn!(%peer_addr, %err, "Failed to decode Wisp packet");
                                continue;
                            }
                        };

                        handle_packet(
                            pkt,
                            peer_addr,
                            &config,
                            &mut streams,
                            &outbound_tx,
                            &cleanup_tx,
                        )
                        .await;
                    }
                    Ok(Message::Close(_)) => {
                        debug!(%peer_addr, "Client sent WebSocket Close");
                        break;
                    }
                    Ok(Message::Ping(_)) | Ok(Message::Pong(_)) | Ok(Message::Frame(_)) => {}
                    Ok(Message::Text(_)) => {
                        warn!(%peer_addr, "Ignoring unexpected text WebSocket frame");
                    }
                    Err(err) => {
                        debug!(%peer_addr, %err, "WebSocket receive error");
                        break;
                    }
                }
            }
        }
    }

    // Dropping `streams` drops all per-stream senders, causing spawned stream tasks to shut down cleanly.
    streams.clear();
    drop(outbound_tx);
    let _ = writer_task.await;
    info!(%peer_addr, "Wisp session closed");
}

async fn handle_packet(
    pkt: Packet,
    peer_addr: SocketAddr,
    config: &Arc<ServerConfig>,
    streams: &mut HashMap<u32, StreamEntry>,
    outbound_tx: &mpsc::Sender<Packet>,
    cleanup_tx: &mpsc::UnboundedSender<u32>,
) {
    match pkt.payload {
        PacketPayload::Connect {
            stream_type,
            port,
            hostname,
        } => {
            if pkt.stream_id == 0 {
                warn!(%peer_addr, "Client attempted CONNECT on reserved stream_id 0");
                return;
            }

            if streams.contains_key(&pkt.stream_id) {
                warn!(%peer_addr, stream_id = pkt.stream_id, "Duplicate stream_id in CONNECT");
                let _ = outbound_tx
                    .send(Packet::close(pkt.stream_id, CloseReason::ServerInvalidInfo))
                    .await;
                return;
            }

            if streams.len() >= config.max_streams_per_conn {
                warn!(%peer_addr, stream_id = pkt.stream_id, "Max streams per connection reached");
                let _ = outbound_tx
                    .send(Packet::close(pkt.stream_id, CloseReason::ServerThrottled))
                    .await;
                return;
            }

            if stream_type == StreamType::Udp && !config.allow_udp {
                let _ = outbound_tx
                    .send(Packet::close(pkt.stream_id, CloseReason::ServerBlocked))
                    .await;
                return;
            }

            let chan_cap = match stream_type {
                StreamType::Tcp => config.buffer_size.max(1) as usize,
                StreamType::Udp => UDP_CHANNEL_CAPACITY,
            };
            let (tx, rx) = mpsc::channel::<Bytes>(chan_cap);
            let buffer_remaining = Arc::new(AtomicU32::new(config.buffer_size));

            streams.insert(
                pkt.stream_id,
                StreamEntry {
                    stream_type,
                    tx,
                    buffer_remaining: Arc::clone(&buffer_remaining),
                },
            );

            let stream_id = pkt.stream_id;
            let cfg = Arc::clone(config);
            let out_tx = outbound_tx.clone();
            let clean_tx = cleanup_tx.clone();

            tokio::spawn(async move {
                match stream_type {
                    StreamType::Tcp => {
                        run_tcp_stream(
                            stream_id,
                            hostname,
                            port,
                            rx,
                            buffer_remaining,
                            cfg,
                            out_tx,
                            clean_tx,
                        )
                        .await;
                    }
                    StreamType::Udp => {
                        run_udp_stream(stream_id, hostname, port, rx, cfg, out_tx, clean_tx).await;
                    }
                }
            });
        }
        PacketPayload::Data(data) => {
            if let Some(entry) = streams.get(&pkt.stream_id) {
                match entry.tx.try_send(data) {
                    Ok(()) => {
                        if entry.stream_type == StreamType::Tcp {
                            entry.buffer_remaining.fetch_sub(1, Ordering::Relaxed);
                        }
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        warn!(
                            %peer_addr,
                            stream_id = pkt.stream_id,
                            "Client exceeded stream buffer; closing stream"
                        );
                        streams.remove(&pkt.stream_id);
                        let _ = outbound_tx
                            .send(Packet::close(pkt.stream_id, CloseReason::ServerThrottled))
                            .await;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        streams.remove(&pkt.stream_id);
                    }
                }
            } else {
                debug!(%peer_addr, stream_id = pkt.stream_id, "DATA for unknown stream");
            }
        }
        PacketPayload::Close { reason } => {
            debug!(%peer_addr, stream_id = pkt.stream_id, ?reason, "Client closed stream");
            streams.remove(&pkt.stream_id);
        }
        PacketPayload::Continue { .. } | PacketPayload::Info { .. } => {
            debug!(%peer_addr, stream_id = pkt.stream_id, "Ignoring unexpected client control packet");
        }
    }
}

async fn resolve_target(
    hostname: &str,
    port: u16,
    block_private_ips: bool,
) -> Result<SocketAddr, CloseReason> {
    let addrs = tokio::net::lookup_host((hostname, port))
        .await
        .map_err(|_| CloseReason::ServerUnreachable)?;

    let mut saw_any = false;
    for addr in addrs {
        saw_any = true;
        if block_private_ips && is_private_ip(addr.ip()) {
            continue;
        }
        return Ok(addr);
    }

    if saw_any {
        Err(CloseReason::ServerBlocked)
    } else {
        Err(CloseReason::ServerUnreachable)
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_tcp_stream(
    stream_id: u32,
    hostname: String,
    port: u16,
    mut rx: mpsc::Receiver<Bytes>,
    buffer_remaining: Arc<AtomicU32>,
    config: Arc<ServerConfig>,
    outbound_tx: mpsc::Sender<Packet>,
    cleanup_tx: mpsc::UnboundedSender<u32>,
) {
    let target_addr = match resolve_target(&hostname, port, config.block_private_ips).await {
        Ok(addr) => addr,
        Err(reason) => {
            let _ = outbound_tx.send(Packet::close(stream_id, reason)).await;
            let _ = cleanup_tx.send(stream_id);
            return;
        }
    };

    let tcp_stream =
        match tokio::time::timeout(config.connect_timeout, TcpStream::connect(target_addr)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(err)) => {
                let reason = match err.kind() {
                    ErrorKind::ConnectionRefused => CloseReason::ServerRefused,
                    ErrorKind::TimedOut => CloseReason::ServerTimeout,
                    ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable => {
                        CloseReason::ServerUnreachable
                    }
                    _ => CloseReason::UnexpectedNetworkError,
                };
                let _ = outbound_tx.send(Packet::close(stream_id, reason)).await;
                let _ = cleanup_tx.send(stream_id);
                return;
            }
            Err(_) => {
                let _ = outbound_tx
                    .send(Packet::close(stream_id, CloseReason::ServerTimeout))
                    .await;
                let _ = cleanup_tx.send(stream_id);
                return;
            }
        };

    let _ = tcp_stream.set_nodelay(true);
    let (mut tcp_read, mut tcp_write) = tcp_stream.into_split();

    let refill_threshold = (config.buffer_size / 2).max(1);
    let out_tx_write = outbound_tx.clone();
    let max_buf = config.buffer_size;

    // Client -> Target TCP writer with Wisp CONTINUE flow control.
    let mut c2s = tokio::spawn(async move {
        let mut consumed_since_continue: u32 = 0;
        while let Some(chunk) = rx.recv().await {
            if tcp_write.write_all(&chunk).await.is_err() {
                return Err(CloseReason::UnexpectedNetworkError);
            }
            let prev = buffer_remaining.fetch_add(1, Ordering::Relaxed);
            let current_remaining = (prev + 1).min(max_buf);
            consumed_since_continue += 1;

            if consumed_since_continue >= refill_threshold {
                consumed_since_continue = 0;
                if out_tx_write
                    .send(Packet::continue_pkt(stream_id, current_remaining))
                    .await
                    .is_err()
                {
                    return Ok(());
                }
            }
        }
        let _ = tcp_write.shutdown().await;
        Ok(())
    });

    // Target TCP -> Client reader.
    let out_tx_read = outbound_tx.clone();
    let mut s2c = tokio::spawn(async move {
        let mut buf = vec![0u8; TCP_READ_BUF_SIZE];
        loop {
            match tcp_read.read(&mut buf).await {
                Ok(0) => return Ok(()),
                Ok(n) => {
                    let payload = Bytes::copy_from_slice(&buf[..n]);
                    if out_tx_read
                        .send(Packet::data(stream_id, payload))
                        .await
                        .is_err()
                    {
                        return Ok(());
                    }
                }
                Err(_) => return Err(CloseReason::UnexpectedNetworkError),
            }
        }
    });

    let close_reason = tokio::select! {
        res = &mut c2s => {
            s2c.abort();
            match res {
                Ok(Ok(())) => None, // Client closed gracefully
                Ok(Err(reason)) => Some(reason),
                Err(_) => Some(CloseReason::Unknown),
            }
        }
        res = &mut s2c => {
            c2s.abort();
            match res {
                Ok(Ok(())) => Some(CloseReason::Voluntary),
                Ok(Err(reason)) => Some(reason),
                Err(_) => Some(CloseReason::Unknown),
            }
        }
    };

    if let Some(reason) = close_reason {
        let _ = outbound_tx.send(Packet::close(stream_id, reason)).await;
    }
    let _ = cleanup_tx.send(stream_id);
}

async fn run_udp_stream(
    stream_id: u32,
    hostname: String,
    port: u16,
    mut rx: mpsc::Receiver<Bytes>,
    config: Arc<ServerConfig>,
    outbound_tx: mpsc::Sender<Packet>,
    cleanup_tx: mpsc::UnboundedSender<u32>,
) {
    let target_addr = match resolve_target(&hostname, port, config.block_private_ips).await {
        Ok(addr) => addr,
        Err(reason) => {
            let _ = outbound_tx.send(Packet::close(stream_id, reason)).await;
            let _ = cleanup_tx.send(stream_id);
            return;
        }
    };

    let bind_addr = if target_addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };

    let socket = match UdpSocket::bind(bind_addr).await {
        Ok(s) => Arc::new(s),
        Err(_) => {
            let _ = outbound_tx
                .send(Packet::close(stream_id, CloseReason::UnexpectedNetworkError))
                .await;
            let _ = cleanup_tx.send(stream_id);
            return;
        }
    };

    if socket.connect(target_addr).await.is_err() {
        let _ = outbound_tx
            .send(Packet::close(stream_id, CloseReason::ServerUnreachable))
            .await;
        let _ = cleanup_tx.send(stream_id);
        return;
    }

    let send_sock = Arc::clone(&socket);
    let mut c2s = tokio::spawn(async move {
        while let Some(datagram) = rx.recv().await {
            if send_sock.send(&datagram).await.is_err() {
                return Err(CloseReason::UnexpectedNetworkError);
            }
        }
        Ok(())
    });

    let recv_sock = Arc::clone(&socket);
    let out_tx_read = outbound_tx.clone();
    let mut s2c = tokio::spawn(async move {
        let mut buf = vec![0u8; UDP_READ_BUF_SIZE];
        loop {
            match recv_sock.recv(&mut buf).await {
                Ok(n) => {
                    let payload = Bytes::copy_from_slice(&buf[..n]);
                    if out_tx_read
                        .send(Packet::data(stream_id, payload))
                        .await
                        .is_err()
                    {
                        return Ok(());
                    }
                }
                Err(_) => return Err(CloseReason::UnexpectedNetworkError),
            }
        }
    });

    let close_reason = tokio::select! {
        res = &mut c2s => {
            s2c.abort();
            match res {
                Ok(Ok(())) => None,
                Ok(Err(reason)) => Some(reason),
                Err(_) => Some(CloseReason::Unknown),
            }
        }
        res = &mut s2c => {
            c2s.abort();
            match res {
                Ok(Ok(())) => Some(CloseReason::Voluntary),
                Ok(Err(reason)) => Some(reason),
                Err(_) => Some(CloseReason::Unknown),
            }
        }
    };

    if let Some(reason) = close_reason {
        let _ = outbound_tx.send(Packet::close(stream_id, reason)).await;
    }
    let _ = cleanup_tx.send(stream_id);
}
