use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Address to bind the WebSocket server on.
    pub bind_addr: SocketAddr,
    /// Initial per-stream TCP packet buffer size advertised via CONTINUE.
    pub buffer_size: u32,
    /// Maximum number of concurrent streams per WebSocket connection.
    pub max_streams_per_conn: usize,
    /// Timeout when connecting to a target TCP host.
    pub connect_timeout: Duration,
    /// Allow UDP proxying (Wisp stream type 0x02).
    pub allow_udp: bool,
    /// Block connections to loopback / private / link-local IP ranges (SSRF protection).
    pub block_private_ips: bool,
    /// Optional MOTD message advertised in Wisp v2 INFO packets.
    pub motd: Option<String>,
    /// Allowed WebSocket path prefix (e.g. "/" accepts all paths, "/wisp/" restricts to that path).
    pub ws_path: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: "0.0.0.0:8080".parse().unwrap(),
            buffer_size: 127,
            max_streams_per_conn: 1024,
            connect_timeout: Duration::from_secs(10),
            allow_udp: true,
            block_private_ips: false,
            motd: Some("rust-wisp server".to_string()),
            ws_path: "/".to_string(),
        }
    }
}

/// Returns true if the IP address is loopback, private, link-local, or otherwise non-global.
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // Unique local fc00::/7
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // Link-local fe80::/10
                || v6.to_ipv4_mapped().is_some_and(|v4| is_private_ip(IpAddr::V4(v4)))
        }
    }
}
