#!/usr/bin/env bash
set -Eeuo pipefail

CLIENT_NS=netobs-client
SERVER_NS=netobs-server
SERVER_IF=veth-server
SERVER_IP=10.0.1.3
SERVER_PORT=8080

if [[ $EUID -ne 0 ]]; then
	echo "Run this script with sudo: sudo $0" >&2
	exit 1
fi

for cmd in ip nc timeout grep; do
	command -v "$cmd" >/dev/null || { echo "Missing required command: $cmd" >&2; exit 1; }
done

if ! ip netns list | awk '{print $1}' | grep -Fxq "$CLIENT_NS" ||
   ! ip netns list | awk '{print $1}' | grep -Fxq "$SERVER_NS"; then
	echo "Test namespaces are missing. Run testing/tc-ipv4-tcp-flow/setup.sh first." >&2
	exit 1
fi

TRACE_PIPE=/sys/kernel/tracing/trace_pipe
if [[ ! -r "$TRACE_PIPE" ]]; then
	TRACE_PIPE=/sys/kernel/debug/tracing/trace_pipe
fi
if [[ ! -r "$TRACE_PIPE" ]]; then
	echo "Cannot read trace_pipe. Is tracefs or debugfs mounted?" >&2
	exit 1
fi

TRACE_LOG="$(mktemp)"
TRACE_PID=
LISTENER_PID=
cleanup() {
	if [[ -n "$LISTENER_PID" ]]; then kill "$LISTENER_PID" >/dev/null 2>&1 || true; fi
	if [[ -n "$TRACE_PID" ]]; then kill "$TRACE_PID" >/dev/null 2>&1 || true; fi
	rm -f "$TRACE_LOG"
}
trap cleanup EXIT

# Start the trace reader first so it is ready before the TCP handshake.
timeout 4s cat "$TRACE_PIPE" >"$TRACE_LOG" &
TRACE_PID=$!
sleep 0.2

ip netns exec "$SERVER_NS" nc -l "$SERVER_PORT" >/dev/null 2>&1 &
LISTENER_PID=$!
sleep 0.2

printf 'hello\n' | ip netns exec "$CLIENT_NS" nc -w 1 "$SERVER_IP" "$SERVER_PORT"

# timeout exits with 124 after its capture window; that is expected.
wait "$TRACE_PID" || trace_status=$?
trace_status=${trace_status:-0}
if [[ $trace_status -ne 0 && $trace_status -ne 124 ]]; then
	echo "Trace reader exited with status $trace_status" >&2
	exit "$trace_status"
fi

if grep 'TCP ' "$TRACE_LOG"; then
	exit 0
fi

echo "No TCP tuple output was captured. Trace pipe contents:" >&2
cat "$TRACE_LOG" >&2
echo "Check that both TC filters are attached and that the kernel allows BPF tracing." >&2
exit 1
