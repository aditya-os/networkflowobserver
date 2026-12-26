# TC IPv4 TCP packet event test

These scripts create an isolated client/server namespace pair, run the Go
event reader on the server-side veth, generate a TCP connection, and print the
decoded metadata events from the BPF ring buffer.

## Run

Build as your normal user from the project root:

```bash
make
```

Then create the test network, run the event reader and traffic test, and clean
up, all with root privileges:

```bash
sudo testing/tc-ipv4-tcp-flow/setup.sh
sudo testing/tc-ipv4-tcp-flow/run.sh
sudo testing/tc-ipv4-tcp-flow/cleanup.sh
```

Setup creates `netobs-client` (`10.0.1.2`) and `netobs-server` (`10.0.1.3`),
connected by a veth pair. The run script starts the Go reader, which attaches
TCX ingress and egress to `veth-server`, then starts a listener and connects
from the client.

This test covers untagged Ethernet IPv4 TCP packets. It reports IPv4 fragment
metadata but does not reassemble packets or maintain flow state. See
`docs/testing/tc-flow-tuple.md` for manual steps and expected event fields.
