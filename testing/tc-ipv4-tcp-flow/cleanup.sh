#!/usr/bin/env bash
set -Eeuo pipefail

if [[ $EUID -ne 0 ]]; then
	echo "Run this script with sudo: sudo $0" >&2
	exit 1
fi

for ns in netobs-client netobs-server; do
	if ip netns list | awk '{print $1}' | grep -Fxq "$ns"; then
		ip netns del "$ns"
	fi
done

echo "Test namespaces and their veth interfaces have been removed."
