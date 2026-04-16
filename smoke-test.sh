#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WASM="$ROOT/target/wasm32-wasip2/release/socks5-wasip2.wasm"
PROXY_PORT="${PROXY_PORT:-19080}"
ECHO_PORT="${ECHO_PORT:-19081}"

cargo build --manifest-path "$ROOT/Cargo.toml" --target=wasm32-wasip2 --release

cleanup() {
  if [[ -n "${PROXY_PID:-}" ]]; then
    kill "$PROXY_PID" 2>/dev/null || true
  fi
  if [[ -n "${ECHO_PID:-}" ]]; then
    kill "$ECHO_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

python3 - "$ECHO_PORT" <<'PY' &
import socket
import sys

port = int(sys.argv[1])
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen(16)
    while True:
        conn, _ = listener.accept()
        with conn:
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                conn.sendall(data)
PY
ECHO_PID=$!

wasmtime run -Scli -Sinherit-network -Stcp -Sallow-ip-name-lookup \
  "$WASM" --listen "127.0.0.1:$PROXY_PORT" &
PROXY_PID=$!

python3 - "$PROXY_PORT" "$ECHO_PORT" <<'PY'
import socket
import sys
import time

proxy_port = int(sys.argv[1])
echo_port = int(sys.argv[2])
deadline = time.time() + 10

while True:
    try:
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=0.2):
            break
    except OSError:
        if time.time() > deadline:
            raise
        time.sleep(0.05)

with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as s:
    s.settimeout(5)
    s.sendall(bytes([5, 1, 0]))
    assert s.recv(2) == bytes([5, 0])

    host = b"localhost"
    port = echo_port.to_bytes(2, "big")
    s.sendall(bytes([5, 1, 0, 3, len(host)]) + host + port)
    response = s.recv(10)
    assert response[0:2] == bytes([5, 0]), response

    payload = b"wasip2 socks5 smoke\n"
    s.sendall(payload)
    got = s.recv(len(payload))
    assert got == payload, got

print("wasmtime SOCKS5 TCP smoke test passed")
PY
