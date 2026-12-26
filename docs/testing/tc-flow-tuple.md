# Testing the TC packet event reader

This test sends TCP traffic between two Linux network namespaces. The Go
reader loads the eBPF object, attaches its programs to TCX ingress and egress,
and prints decoded metadata events from the BPF ring buffer.

## Requirements

- Linux kernel 6.6 or newer with BTF and TCX support.
- `clang`, `bpftool`, and Go. Go module access is needed to download
  `github.com/cilium/ebpf` and its dependencies on the first build.
- `iproute2` and OpenBSD netcat (`nc`).
- Root privileges for loading and attaching eBPF programs.

## Build

From the project root, as your normal user:

```bash
make
```

This creates `build/flow_tuple.bpf.o` and `build/networkflowobserver`.

## Create the test network

Check that the namespace names are not already in use, then create the
client/server namespaces and their veth pair:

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

Or run `sudo testing/tc-ipv4-tcp-flow/setup.sh` to create this topology.

## Start the reader and generate traffic

In terminal 1, start the reader inside the server namespace. It attaches both
TCX directions to `veth-server` and prints each event:

```bash
sudo ip netns exec netobs-server \
  "$PWD/build/networkflowobserver" -iface veth-server \
  -object "$PWD/build/flow_tuple.bpf.o"
```

In terminal 2, start a listener:

```bash
sudo ip netns exec netobs-server nc -l 8080
```

In terminal 3, connect from the client and send a line:

```bash
printf 'hello\n' | sudo ip netns exec netobs-client nc -w 1 10.0.1.3 8080
```

The reader should print lines similar to:

```text
time_ns=... dir=ingress ifindex=... proto=TCP src=10.0.1.2:49152 dst=10.0.1.3:8080 ip_len=... frame_len=... tcp_flags=[SYN]
time_ns=... dir=egress ifindex=... proto=TCP src=10.0.1.3:8080 dst=10.0.1.2:49152 ip_len=... frame_len=... tcp_flags=[SYN ACK]
```

The client source port varies. Press Ctrl-C in terminal 1 to stop the reader;
it detaches its TCX links and prints the ring-buffer drop count.

To check fragmentation, install Scapy if needed (`sudo apt install
python3-scapy`), leave the reader running, and send fragmented IPv4/TCP from
the client namespace:

```bash
sudo ip netns exec netobs-client python3 - <<'PY'
from scapy.all import IP, TCP, Raw, fragment, send

packet = IP(src="10.0.1.2", dst="10.0.1.3", id=0x4242) / \
         TCP(sport=49153, dport=8080, flags="S") / Raw(b"x" * 40)
for part in fragment(packet, fragsize=24):
    send(part, verbose=False)
PY
```

The first fragment should include ports and `tcp_flags=[SYN]` with offset 0.
Later fragments should show the same fragment ID, nonzero byte offsets, and
`src=10.0.1.2:?`, `dst=10.0.1.3:?`, and `tcp_flags=unavailable`.

## Scripted test

After building, run:

```bash
sudo testing/tc-ipv4-tcp-flow/setup.sh
sudo testing/tc-ipv4-tcp-flow/run.sh
sudo testing/tc-ipv4-tcp-flow/cleanup.sh
```

## Fragment event behavior

Every IPv4 TCP fragment generates a metadata event. The first fragment can
include ports and TCP flags when those bytes are present. Later fragments
include the IPv4 fragment ID and byte offset, with ports and flags marked
unavailable. The eBPF program does not reassemble fragments; userspace can
correlate them by interface, direction, addresses, protocol, and fragment ID.

This first version does not parse VLAN-tagged frames or IPv6. Event byte
payloads are not copied to userspace.

## Cleanup

Remove the test namespaces, their veth interfaces, and any remaining
attachments with:

```bash
sudo testing/tc-ipv4-tcp-flow/cleanup.sh
```
