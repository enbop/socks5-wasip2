# socks5-wasip2

Minimal SOCKS5 TCP proxy for `wasm32-wasip2` and Wasmtime.

## Scope

- SOCKS5 `NO AUTH` negotiation.
- TCP `CONNECT`.
- IPv4, IPv6, and domain-name targets.
- `BIND`, `UDP ASSOCIATE`, and username/password authentication are intentionally not implemented yet.

## Architecture

The proxy is a single Tokio current-thread application:

- `TcpListener` accepts SOCKS5 clients.
- Each accepted TCP stream is handled by a Tokio task.
- The SOCKS5 handshake and request parser are small local protocol routines based on RFC 1928.
- `CONNECT` opens a `tokio::net::TcpStream` to the requested target.
- `tokio::io::copy_bidirectional` relays bytes until either side closes.

The project uses Tokio 1.52.1 from crates.io and enables `--cfg tokio_unstable` in `.cargo/config.toml`, because `tokio::net` for `wasm32-wasip2` is still behind Tokio's unstable WASI support.

Domain-name targets use `wasi:sockets/ip-name-lookup` directly before connecting by IP address. This avoids Tokio's `ToSocketAddrs` DNS path, which currently tries to spawn a blocking worker thread that is not available on WASIp2.

## Build

```bash
cargo build --target=wasm32-wasip2 --release
```

The resulting module is:

```text
target/wasm32-wasip2/release/socks5-wasip2.wasm
```

Tagged GitHub releases publish the prebuilt module as
`socks5-wasip2.wasm`.

## Run With Wasmtime

```bash
wasmtime run -Scli -Sinherit-network -Stcp -Sallow-ip-name-lookup \
  target/wasm32-wasip2/release/socks5-wasip2.wasm --listen 127.0.0.1:1080
```

Then point a SOCKS5 client at `127.0.0.1:1080`.

Example:

```bash
curl --socks5-hostname 127.0.0.1:1080 http://example.com/
```

## Smoke Test

This repository includes a local smoke test that builds the Wasm binary, starts a host TCP echo server, runs the proxy under Wasmtime, and sends bytes through SOCKS5:

```bash
./smoke-test.sh
```
