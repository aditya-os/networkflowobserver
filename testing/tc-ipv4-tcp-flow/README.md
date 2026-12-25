# TC IPv4 TCP flow tuple test

These scripts create an isolated client/server network namespace pair, attach
the TC ingress and egress programs to the server-side veth, generate a TCP
connection, and print the tuple lines captured from `bpf_printk`.

## Run

From the project root, build the BPF object as your normal user:

```bash
make
```

Then set up and run the test with root privileges:

```bash
sudo testing/tc-ipv4-tcp-flow/setup.sh
sudo testing/tc-ipv4-tcp-flow/run.sh
```

The setup creates `netobs-client` (`10.0.1.2`) and `netobs-server`
(`10.0.1.3`), connected by a veth pair. It attaches both TC sections to
`veth-server` in the server namespace. The run script starts a listener,
connects from the client, reads the kernel trace pipe for up to four seconds,
and prints captured TCP tuples.

## Cleanup

Remove the namespaces, veth pair, qdisc, and attached programs with:

```bash
sudo testing/tc-ipv4-tcp-flow/cleanup.sh
```

If setup reports that a namespace already exists, inspect it before running
cleanup; the cleanup script removes the named test namespaces.

This test covers untagged Ethernet IPv4 TCP packets only. The eBPF program
prints tuples with `bpf_printk`; it does not store flows or export events to a
userspace application.
