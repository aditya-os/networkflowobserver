#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd -- "$SCRIPT_DIR/../.." && pwd)"

CLIENT_NS=netobs-client
SERVER_NS=netobs-server
SERVER_IF=veth-server
SERVER_IP=10.0.1.3
SERVER_PORT=8080
READER="$PROJECT_DIR/build/networkflowobserver"
BPF_OBJ="$PROJECT_DIR/build/flow_tuple.bpf.o"

if [[ $EUID -ne 0 ]]; then
	echo "Run this script with sudo: sudo $0" >&2
	exit 1
fi

for cmd in ip nc timeout grep; do
	command -v "$cmd" >/dev/null || { echo "Missing required command: $cmd" >&2; exit 1; }
done

if [[ ! -x "$READER" || ! -r "$BPF_OBJ" ]]; then
	echo "Build the eBPF program and Go reader from the project root with: make" >&2
	exit 1
fi

if ! ip netns list | awk '{print $1}' | grep -Fxq "$CLIENT_NS" ||
   ! ip netns list | awk '{print $1}' | grep -Fxq "$SERVER_NS"; then
	echo "Test namespaces are missing. Run testing/tc-ipv4-tcp-flow/setup.sh first." >&2
	exit 1
fi

EVENT_LOG="$(mktemp)"
READER_PID=
LISTENER_PID=
cleanup() {
	if [[ -n "$LISTENER_PID" ]]; then kill "$LISTENER_PID" >/dev/null 2>&1 || true; fi
	if [[ -n "$READER_PID" ]]; then kill "$READER_PID" >/dev/null 2>&1 || true; fi
	rm -f "$EVENT_LOG"
}
trap cleanup EXIT

# Start the Go reader first so its TCX links are attached before the handshake.
timeout 4s ip netns exec "$SERVER_NS" "$READER" \
	-iface "$SERVER_IF" -object "$BPF_OBJ" >"$EVENT_LOG" 2>&1 &
READER_PID=$!
sleep 0.2

ip netns exec "$SERVER_NS" nc -l "$SERVER_PORT" >/dev/null 2>&1 &
LISTENER_PID=$!
sleep 0.2

printf 'hello\n' | ip netns exec "$CLIENT_NS" nc -w 1 "$SERVER_IP" "$SERVER_PORT"

# timeout may exit with 124 after the capture window; that is expected.
wait "$READER_PID" || reader_status=$?
reader_status=${reader_status:-0}
if [[ $reader_status -ne 0 && $reader_status -ne 124 ]]; then
	echo "Go reader exited with status $reader_status:" >&2
	cat "$EVENT_LOG" >&2
	exit "$reader_status"
fi

if grep 'proto=TCP' "$EVENT_LOG"; then
	exit 0
fi

echo "No TCP packet events were captured. Go reader output:" >&2
cat "$EVENT_LOG" >&2
echo "Check that the Go reader can attach TCX and that the client sent traffic." >&2
exit 1
