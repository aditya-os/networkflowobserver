#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd -- "$SCRIPT_DIR/../.." && pwd)"

CLIENT_NS=netobs-client
SERVER_NS=netobs-server
CLIENT_IF=veth-client
SERVER_IF=veth-server
CLIENT_IP=10.0.1.2/24
SERVER_IP=10.0.1.3/24
if [[ $EUID -ne 0 ]]; then
	echo "Run this script with sudo: sudo $0" >&2
	exit 1
fi

for cmd in ip; do
	command -v "$cmd" >/dev/null || { echo "Missing required command: $cmd" >&2; exit 1; }
done

if ip netns list | awk '{print $1}' | grep -Fxq "$CLIENT_NS" ||
   ip netns list | awk '{print $1}' | grep -Fxq "$SERVER_NS"; then
	echo "A test namespace already exists. Run testing/tc-ipv4-tcp-flow/cleanup.sh first." >&2
	exit 1
fi

created_client=0
created_server=0
cleanup_partial() {
	if [[ $created_client -eq 1 ]]; then ip netns del "$CLIENT_NS" >/dev/null 2>&1 || true; fi
	if [[ $created_server -eq 1 ]]; then ip netns del "$SERVER_NS" >/dev/null 2>&1 || true; fi
}
trap cleanup_partial ERR

ip netns add "$CLIENT_NS"
created_client=1
ip netns add "$SERVER_NS"
created_server=1
ip link add "$CLIENT_IF" type veth peer name "$SERVER_IF"
ip link set "$CLIENT_IF" netns "$CLIENT_NS"
ip link set "$SERVER_IF" netns "$SERVER_NS"

ip -n "$CLIENT_NS" addr add "$CLIENT_IP" dev "$CLIENT_IF"
ip -n "$SERVER_NS" addr add "$SERVER_IP" dev "$SERVER_IF"
ip -n "$CLIENT_NS" link set lo up
ip -n "$SERVER_NS" link set lo up
ip -n "$CLIENT_NS" link set "$CLIENT_IF" up
ip -n "$SERVER_NS" link set "$SERVER_IF" up

trap - ERR
echo "Test network is ready. The Go reader will attach TCX ingress and egress to $SERVER_IF in $SERVER_NS."
echo "Next: sudo $SCRIPT_DIR/run.sh"
