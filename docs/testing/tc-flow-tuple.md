# Testing the TC TCP flow tuple observer

This guide builds and attaches the TC eBPF program to a veth interface between
two Linux network namespaces. It checks that the ingress and egress programs
print the directional IPv4 TCP five-tuple.

## Requirements

- Linux with eBPF support and kernel BTF available at `/sys/kernel/btf/vmlinux`.
- `clang`, `bpftool`, `iproute2` (`ip` and `tc`), and netcat installed.
- `sudo` access for creating namespaces and attaching eBPF programs.

The commands below assume Ubuntu's OpenBSD netcat, where `nc -l 8080` starts a
listener.

## Build

From the project root:

```bash
make
```

This creates `build/flow_tuple.bpf.o`. The Makefile also generates
`build/vmlinux.h` from the running kernel's BTF if it does not already exist.

## Create the test network

The test uses these names and addresses:

| Namespace | Interface | Address |
| --- | --- | --- |
| `netobs-client` | `veth-client` | `10.0.1.2/24` |
| `netobs-server` | `veth-server` | `10.0.1.3/24` |

Check that these namespace names are not already in use, then create the veth
pair and configure both ends:

```bash
sudo ip netns add netobs-client
sudo ip netns add netobs-server
sudo ip link add veth-client type veth peer name veth-server
sudo ip link set veth-client netns netobs-client
sudo ip link set veth-server netns netobs-server

sudo ip -n netobs-client addr add 10.0.1.2/24 dev veth-client
sudo ip -n netobs-server addr add 10.0.1.3/24 dev veth-server
sudo ip -n netobs-client link set lo up
sudo ip -n netobs-server link set lo up
sudo ip -n netobs-client link set veth-client up
sudo ip -n netobs-server link set veth-server up
```

## Attach the TC programs

Run these commands from the project root so `$PWD` points to the repository:

```bash
sudo ip netns exec netobs-server tc qdisc add dev veth-server clsact
sudo ip netns exec netobs-server tc filter add dev veth-server ingress bpf da \
  obj "$PWD/build/flow_tuple.bpf.o" sec tc/ingress
sudo ip netns exec netobs-server tc filter add dev veth-server egress bpf da \
  obj "$PWD/build/flow_tuple.bpf.o" sec tc/egress
```

Confirm both filters are attached:

```bash
sudo ip netns exec netobs-server tc filter show dev veth-server ingress
sudo ip netns exec netobs-server tc filter show dev veth-server egress
```

## Generate and observe TCP traffic

In one terminal, read the kernel trace pipe:

```bash
sudo cat /sys/kernel/tracing/trace_pipe
```

In a second terminal, start a TCP listener:

```bash
sudo ip netns exec netobs-server nc -l 8080
```

In a third terminal, connect from the client and send one line:

```bash
printf 'hello\n' | sudo ip netns exec netobs-client nc -w 1 10.0.1.3 8080
```

The trace pipe should show packet tuples in both directions, with lines similar
to these (the client source port varies):

```text
dir=0 TCP 10.0.1.2:49152 -> 10.0.1.3:8080
dir=1 TCP 10.0.1.3:8080 -> 10.0.1.2:49152
```

`dir=0` means the packet entered `veth-server`; `dir=1` means it left
`veth-server`. The program observes the handshake and data packets as separate
packet events. Stop the trace reader with Ctrl-C when finished.

## Current scope

The current BPF program prints tuples using `bpf_printk`; it does not keep a
flow table or send events to a userspace application. It currently parses
untagged Ethernet IPv4 TCP packets. IPv6, VLAN-tagged traffic, and non-TCP
packets are not reported.

## Cleanup

Delete the test namespaces to remove the veth pair and attached TC programs:

```bash
sudo ip netns del netobs-client
sudo ip netns del netobs-server
```
