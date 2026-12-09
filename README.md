# rust-wisp

A lightweight, async **Wisp (v1 & v2)** WebSocket multiplexing proxy server written in Rust with `tokio` and `tokio-tungstenite`.

## Features

- **Wisp v1 & v2 support** — Automatically negotiates Wisp v2 when `Sec-WebSocket-Protocol` is present and falls back to v1 otherwise.
- **TCP & UDP multiplexing** — Proxies multiple TCP and UDP streams over a single WebSocket connection, including zero-RTT `DATA` packets immediately after `CONNECT`.
- **Flow control** — Per-stream TCP backpressure via Wisp `CONTINUE` packets.
- **Security controls** — Optional SSRF protection (`--block-private-ips`), per-connection stream limits, and endpoint path filtering.

## Quick Start

### Build

```bash
cargo build --release
```

### Run

```bash
./target/release/rust-wisp --bind 0.0.0.0:8080
```

Or run directly with Cargo:

```bash
cargo run --release -- --bind 0.0.0.0:8080 --path /wisp/ --block-private-ips
```

## Configuration

All CLI flags can also be set via environment variables:

| Flag | Env Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `-b, --bind <ADDR>` | `WISP_BIND` | `0.0.0.0:8080` | Listen address |
| `--path <PATH>` | `WISP_PATH` | `/` | WebSocket endpoint path prefix |
| `--buffer-size <N>` | `WISP_BUFFER_SIZE` | `127` | Per-stream TCP `CONTINUE` buffer window |
| `--max-streams <N>` | `WISP_MAX_STREAMS` | `1024` | Max concurrent streams per connection |
| `--connect-timeout <SECS>` | `WISP_CONNECT_TIMEOUT` | `10` | Upstream TCP connect timeout |
| `--disable-udp` | `WISP_DISABLE_UDP` | `false` | Disable UDP proxying |
| `--block-private-ips` | `WISP_BLOCK_PRIVATE_IPS` | `false` | Block loopback, private, and link-local IPs |
| `--motd <TEXT>` | `WISP_MOTD` | `rust-wisp server` | MOTD advertised in Wisp v2 `INFO` packets |

## Testing

```bash
cargo test
```

## License

MIT — see [LICENSE](LICENSE).
