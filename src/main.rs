use std::net::SocketAddr;
use std::time::Duration;

use clap::Parser;
use tracing_subscriber::EnvFilter;

use rust_wisp::config::ServerConfig;

#[derive(Debug, Parser)]
#[command(name = "rust-wisp", version, about = "Wisp (v1 & v2) WebSocket proxy server in Rust")]
struct Cli {
    /// Socket address to listen on
    #[arg(short, long, env = "WISP_BIND", default_value = "0.0.0.0:8080")]
    bind: SocketAddr,

    /// WebSocket endpoint path prefix (e.g. "/" or "/wisp/")
    #[arg(long, env = "WISP_PATH", default_value = "/")]
    path: String,

    /// Per-stream TCP packet buffer size (CONTINUE window)
    #[arg(long, env = "WISP_BUFFER_SIZE", default_value_t = 127)]
    buffer_size: u32,

    /// Maximum concurrent multiplexed streams per WebSocket connection
    #[arg(long, env = "WISP_MAX_STREAMS", default_value_t = 1024)]
    max_streams: usize,

    /// Upstream TCP connect timeout in seconds
    #[arg(long, env = "WISP_CONNECT_TIMEOUT", default_value_t = 10)]
    connect_timeout: u64,

    /// Disable UDP proxying
    #[arg(long, env = "WISP_DISABLE_UDP", default_value_t = false)]
    disable_udp: bool,

    /// Block connections to loopback, private, and link-local IP addresses
    #[arg(long, env = "WISP_BLOCK_PRIVATE_IPS", default_value_t = false)]
    block_private_ips: bool,

    /// Optional MOTD string advertised in Wisp v2 INFO packets
    #[arg(long, env = "WISP_MOTD", default_value = "rust-wisp server")]
    motd: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    let config = ServerConfig {
        bind_addr: cli.bind,
        buffer_size: cli.buffer_size,
        max_streams_per_conn: cli.max_streams,
        connect_timeout: Duration::from_secs(cli.connect_timeout),
        allow_udp: !cli.disable_udp,
        block_private_ips: cli.block_private_ips,
        motd: if cli.motd.is_empty() {
            None
        } else {
            Some(cli.motd)
        },
        ws_path: cli.path,
    };

    tokio::select! {
        res = rust_wisp::server::run(config) => {
            res?;
        }
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("Received Ctrl+C, shutting down");
        }
    }

    Ok(())
}
