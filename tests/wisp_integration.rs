use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{header, HeaderValue};
use tokio_tungstenite::tungstenite::Message;

use rust_wisp::config::ServerConfig;
use rust_wisp::protocol::{
    extension_id, CloseReason, Extension, Packet, PacketPayload, StreamType, WISP_V2_MAJOR,
    WISP_V2_MINOR,
};

#[test]
fn packet_codec_roundtrip() {
    let packets = vec![
        Packet::connect(42, StreamType::Tcp, 443, "example.com".to_string()),
        Packet::connect(99, StreamType::Udp, 53, "1.1.1.1".to_string()),
        Packet::data(42, Bytes::from_static(b"hello wisp")),
        Packet::continue_pkt(0, 127),
        Packet::close(42, CloseReason::ServerRefused),
        Packet::info(
            WISP_V2_MAJOR,
            WISP_V2_MINOR,
            vec![Extension::udp(), Extension::motd("welcome")],
        ),
    ];

    for original in packets {
        let encoded = original.encode();
        let decoded = Packet::decode(encoded).expect("decode failed");
        assert_eq!(original, decoded);
    }
}

async fn start_test_wisp_server(config: ServerConfig) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = rust_wisp::server::serve(listener, config).await;
    });
    addr
}

async fn start_tcp_echo_server() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

async fn start_udp_echo_server() -> std::net::SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..n], peer).await;
        }
    });
    addr
}

async fn recv_packet<S>(ws: &mut S) -> Packet
where
    S: futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    loop {
        let msg = ws.next().await.expect("ws closed").expect("ws err");
        if let Message::Binary(data) = msg {
            return Packet::decode(data).expect("valid wisp packet");
        }
    }
}

#[tokio::test]
async fn wisp_v1_tcp_multiplex_and_flow_control() {
    let echo_addr = start_tcp_echo_server().await;
    let cfg = ServerConfig {
        buffer_size: 4,
        ..ServerConfig::default()
    };
    let wisp_addr = start_test_wisp_server(cfg).await;

    let url = format!("ws://{wisp_addr}/");
    let (mut ws, _) = connect_async(url).await.expect("ws connect failed");

    // Wisp v1 starts with CONTINUE on stream 0.
    let first = recv_packet(&mut ws).await;
    assert_eq!(first, Packet::continue_pkt(0, 4));

    // Open two concurrent TCP streams and send zero-RTT DATA right after CONNECT.
    for (stream_id, msg) in [(1u32, b"stream-one-data" as &[u8]), (2u32, b"stream-two-data")] {
        ws.send(Message::Binary(
            Packet::connect(
                stream_id,
                StreamType::Tcp,
                echo_addr.port(),
                "127.0.0.1".to_string(),
            )
            .encode(),
        ))
        .await
        .unwrap();

        ws.send(Message::Binary(
            Packet::data(stream_id, Bytes::from_static(msg)).encode(),
        ))
        .await
        .unwrap();
    }

    // Send a second packet on stream 1 so consumed packets reach refill_threshold (4/2 = 2)
    // and trigger a CONTINUE packet.
    ws.send(Message::Binary(
        Packet::data(1, Bytes::from_static(b"-more")).encode(),
    ))
    .await
    .unwrap();

    let mut s1_buf = Vec::new();
    let mut s2_buf = Vec::new();
    let mut saw_continue_s1 = false;

    while s1_buf.len() < b"stream-one-data-more".len()
        || s2_buf.len() < b"stream-two-data".len()
        || !saw_continue_s1
    {
        let pkt = recv_packet(&mut ws).await;
        match pkt {
            Packet {
                stream_id: 1,
                payload: PacketPayload::Data(d),
            } => s1_buf.extend_from_slice(&d),
            Packet {
                stream_id: 2,
                payload: PacketPayload::Data(d),
            } => s2_buf.extend_from_slice(&d),
            Packet {
                stream_id: 1,
                payload: PacketPayload::Continue { buffer_remaining },
            } => {
                assert!((1..=4).contains(&buffer_remaining));
                saw_continue_s1 = true;
            }
            other => panic!("unexpected packet: {other:?}"),
        }
    }

    assert_eq!(s1_buf, b"stream-one-data-more");
    assert_eq!(s2_buf, b"stream-two-data");
    assert!(saw_continue_s1);

    // Cleanly close streams.
    ws.send(Message::Binary(
        Packet::close(1, CloseReason::Voluntary).encode(),
    ))
    .await
    .unwrap();
    ws.send(Message::Binary(
        Packet::close(2, CloseReason::Voluntary).encode(),
    ))
    .await
    .unwrap();
}

#[tokio::test]
async fn wisp_v2_handshake_and_udp_echo() {
    let udp_echo_addr = start_udp_echo_server().await;
    let wisp_addr = start_test_wisp_server(ServerConfig::default()).await;

    let mut req = format!("ws://{wisp_addr}/").into_client_request().unwrap();
    req.headers_mut().insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static("wisp-v2"),
    );

    let (mut ws, resp) = connect_async(req).await.expect("ws v2 connect failed");
    assert_eq!(
        resp.headers()
            .get(header::SEC_WEBSOCKET_PROTOCOL)
            .and_then(|v| v.to_str().ok()),
        Some("wisp-v2")
    );

    // Server sends INFO first in Wisp v2.
    let info_pkt = recv_packet(&mut ws).await;
    match info_pkt {
        Packet {
            stream_id: 0,
            payload:
                PacketPayload::Info {
                    major_version,
                    minor_version,
                    extensions,
                },
        } => {
            assert_eq!(major_version, WISP_V2_MAJOR);
            assert_eq!(minor_version, WISP_V2_MINOR);
            assert!(extensions.iter().any(|e| e.id == extension_id::UDP));
            assert!(extensions.iter().any(|e| e.id == extension_id::MOTD));
        }
        other => panic!("expected INFO packet, got {other:?}"),
    }

    // Client responds with INFO.
    ws.send(Message::Binary(
        Packet::info(WISP_V2_MAJOR, WISP_V2_MINOR, vec![Extension::udp()]).encode(),
    ))
    .await
    .unwrap();

    // Server sends CONTINUE on stream 0.
    let cont_pkt = recv_packet(&mut ws).await;
    assert_eq!(cont_pkt, Packet::continue_pkt(0, 127));

    // Open UDP stream and echo a datagram.
    ws.send(Message::Binary(
        Packet::connect(
            7,
            StreamType::Udp,
            udp_echo_addr.port(),
            "127.0.0.1".to_string(),
        )
        .encode(),
    ))
    .await
    .unwrap();
    ws.send(Message::Binary(
        Packet::data(7, Bytes::from_static(b"udp-ping")).encode(),
    ))
    .await
    .unwrap();

    let echoed = recv_packet(&mut ws).await;
    assert_eq!(echoed, Packet::data(7, Bytes::from_static(b"udp-ping")));
}

#[tokio::test]
async fn private_ip_blocking_returns_server_blocked() {
    let cfg = ServerConfig {
        block_private_ips: true,
        ..ServerConfig::default()
    };
    let wisp_addr = start_test_wisp_server(cfg).await;

    let (mut ws, _) = connect_async(format!("ws://{wisp_addr}/"))
        .await
        .expect("ws connect failed");

    let _ = recv_packet(&mut ws).await; // initial CONTINUE

    ws.send(Message::Binary(
        Packet::connect(10, StreamType::Tcp, 80, "127.0.0.1".to_string()).encode(),
    ))
    .await
    .unwrap();

    let resp = recv_packet(&mut ws).await;
    assert_eq!(resp, Packet::close(10, CloseReason::ServerBlocked));
}
