# networkflowobserver

## 1. Project Overview

networkflowobserver is an eBPF-based network observability tool designed to monitor network traffic, identify TCP flows, reconstruct their connection lifecycle, and expose useful network-level insights.

The initial focus is on TCP flow visibility.

The system should be lightweight and capable of running independently on a Linux machine without requiring external infrastructure.

### Primary goals

1. Observe network packets using eBPF.
2. Identify TCP flows using packet metadata.
3. Track TCP connection lifecycle and state transitions.
4. Expose live flow information through a local CLI.
5. Provide statistics and exportable flow information.
6. Eventually support distributed agents and centralized analytics.

### Non-goals for the initial implementation

The initial version should not depend on:

- Kafka.
- A database.
- Kubernetes.
- A centralized collector.
- An AI/ML service.
- Docker or other container infrastructure.

The first milestone is a standalone network observer.

---

# 2. High-Level Architecture

## 2.1 Architectural overview

The system consists of two primary components:

**1. eBPF packet observer**

Responsible for observing packets in the Linux networking path and extracting relevant packet metadata.

**2. Go-based flow processor**

Responsible for consuming packet events, identifying flows, maintaining flow state, calculating statistics and exposing information to the user.

Conceptual architecture:

```text
                 Linux Network Stack
                         |
                         |
                 TC eBPF Programs
                  Ingress / Egress
                         |
                         |
                 Packet Metadata
                         |
                         |
                    Ring Buffer
                         |
                         |
                  Go Application
                         |
              +----------+----------+
              |          |          |
          Event       Flow       Statistics
          Parser      Tracker     Engine
              |          |          |
              +----------+----------+
                         |
                         |
                    CLI / JSON
```

## 2.2 Separation of responsibilities

### eBPF layer

- Observe packets at selected network interfaces.
- Extract Ethernet/IP/TCP metadata as required.
- Identify TCP flags and relevant packet information.
- Emit compact events to user space.
- Avoid complex flow-state management in the initial implementation.

### Go layer

- Consume events from the eBPF ring buffer.
- Parse and validate events.
- Identify flows.
- Maintain flow lifecycle.
- Handle retransmissions and duplicate observations.
- Calculate flow statistics.
- Handle timeouts and stale-flow cleanup.
- Expose information through CLI and JSON output.

The separation between packet collection and flow processing is a fundamental design principle.

## 2.3 Standalone-first architecture

The Go application and eBPF programs must work together as a standalone deployment.

A user should be able to run the observer on a Linux machine and inspect its network flows locally.

No central service should be required.

## 2.4 Future distributed architecture

The architecture should eventually support two deployment modes:

**Mode A: Standalone observer**

```text
Linux Host
  |
  +-- eBPF
  |
  +-- Go Agent
  |
  +-- Local CLI
```

**Mode B: Distributed observers**

```text
Linux Host A              Linux Host B
    |                          |
  eBPF                       eBPF
    |                          |
  Go Agent                   Go Agent
    |                          |
    +------------+-------------+
                 |
          Central Collector
                 |
          Analytics Engine
                 |
          Network Insights
```

The distributed architecture is a future extension. It must not become a dependency of the standalone implementation.

---

# 3. Initial Development Environment

The initial development environment consists of:

- Ubuntu Server 24.04.5 LTS.
- Linux kernel 6.8.0-163-generic.
- Go 1.22.2.
- GCC 13.3.0.
- Clang 18.1.3.
- LLVM 18.1.3.
- Go module access for `github.com/cilium/ebpf`.
- bpftool 7.4.0.
- Kernel BTF support.

The project is being developed inside a Linux VM running on an Intel Mac.

Project directory:

```text
/home/aditya/projects/netobserver
```

---

# 4. Low-Level Design

## 4.1 Packet observation

The initial implementation will use Linux TC (Traffic Control) hooks.

Use:

- `BPF_PROG_TYPE_SCHED_CLS`
- TC ingress
- TC egress

TC is selected because we want to observe traffic in both directions.

The eBPF program will initially extract:

- Source IP.
- Destination IP.
- Source port.
- Destination port.
- IP protocol.
- TCP flags.
- IPv4 total length and captured frame length.
- Observation direction.
- Timestamp.
- Interface index.
- IPv4 fragment ID, byte offset, and more-fragments bit.

The fixed-width event ABI is versioned and uses big-endian multi-byte fields.
Ports and TCP flags have validity bits because later IPv4 fragments do not
contain a TCP header. Packet payload is not exported.

## 4.2 Initial network test topology

The first test environment will consist of two Linux network namespaces connected through a veth pair.

```text
       Client Namespace
       10.0.1.2
            |
       veth-client
            |
            |
       veth-server
            |
       10.0.1.3
       Server Namespace
```

The namespaces will be named:

- `netobs-client`
- `netobs-server`

A veth pair will connect them.

The initial observer will attach to the `veth-server` interface.

This allows observation of traffic in both directions:

- Client-to-server traffic enters `veth-server` through ingress.
- Server-to-client traffic leaves `veth-server` through egress.

Attaching at one interface avoids observing the same packet twice through both ends of the veth pair in this initial test topology.

## 4.3 Packet event transport

The eBPF program communicates with Go through a BPF ring buffer. The initial
reader is `cmd/networkflowobserver`; it loads the BPF object, attaches the
ingress and egress programs with TCX, and prints decoded events. It is a packet
event reader, not yet a flow table or connection-state processor. It uses the
native Go `github.com/cilium/ebpf` library to load and attach programs and its
`ringbuf` package to consume events, without cgo or system libbpf dependencies.

The event format must be:

- Fixed-width.
- Versioned.
- C-compatible.
- Efficient to serialize and deserialize.
- Independent of Go-specific data types.

Do not place Go strings or pointers in eBPF event structures.

The C and Go representations must remain compatible.

For version 1, the record includes a monotonic timestamp, interface index,
frame and IPv4 lengths, IPv4 addresses, fragment ID and offset, ports, TCP
flags, direction, and field-validity flags. BPF ring-buffer reservation
failures increment a counter that the reader reports when it exits.

## 4.4 Flow identification

A TCP flow is initially identified using the five-tuple:

```text
Source IP
Destination IP
Source Port
Destination Port
Protocol
```

Later fragments do not contain TCP ports. The BPF event carries the IPv4
source/destination, protocol, ID, offset, direction, and interface so the Go
flow processor can correlate fragments with the first fragment. The reader
currently reports fragment metadata but does not yet do that correlation or
maintain flow entries. Unresolved/out-of-order fragment handling belongs in
the future Go flow processor.

The observation context must also be considered as the design evolves.

For example, distributed agents may observe the same packet at different interfaces or hosts.

The implementation should eventually distinguish:

- Flow identity.
- Agent identity.
- Observation point.
- Packet observation identity.

Avoid treating every observed packet as a unique network packet when multiple agents or interfaces may observe the same traffic.

## 4.5 TCP connection state tracking

The Go flow processor will reconstruct an approximate TCP state machine from observed packets.

It does not directly read the Linux kernel's internal TCP connection state.

Initial states:

| State | Meaning |
|---|---|
| SYN | Initial connection request observed |
| SYN_ACK | SYN-ACK response observed |
| ESTABLISHED | Final handshake ACK observed |
| CLOSING | Connection teardown started |
| FIN1 / FIN2 | FIN exchange observed from the two directions |
| RESET | RST observed |
| CLOSED | Connection considered closed |

The state machine should account for:

- Retransmitted SYN packets.
- Retransmitted SYN-ACK packets.
- Missing packets.
- Out-of-order observations.
- Asymmetric traffic visibility.
- FIN retransmissions.
- RST packets.
- Incomplete handshakes.
- Idle connection expiration.

The exact transition rules will be refined during implementation.

A connection observed after its initial SYN may need to be represented as an incomplete or partially observed flow.

## 4.6 Flow tracking and statistics

The Go application will maintain a flow table.

Initial per-flow information:

- Flow identifier.
- Five-tuple.
- First observed timestamp.
- Last observed timestamp.
- TCP state.
- Packet count.
- Byte count.
- Directional packet and byte counters.
- TCP flags observed.
- Flow age.

The implementation should support cleanup of expired flows.

## 4.7 CLI

The initial CLI should provide the following conceptual commands:

```bash
networkflowobserver flows
networkflowobserver watch
networkflowobserver flow <flow-id>
networkflowobserver stats
networkflowobserver export --format json
```

Expected functionality:

| Command | Purpose |
|---|---|
| `flows` | Display active flows |
| `watch` | Continuously display flow activity |
| `flow` | Show detailed information about a flow |
| `stats` | Display aggregate statistics |
| `export` | Export flow information as JSON |

These are proposed command names; final CLI structure can be decided during implementation.

---

# 5. Important Architectural Decisions

The following decisions have been made:

1. Build a standalone observer first.
2. Use eBPF for packet observation.
3. Use Go for flow processing and application logic.
4. Keep packet collection separate from flow-state processing.
5. Use TC ingress and egress hooks initially.
6. Use a ring buffer for eBPF-to-Go event transport.
7. Use fixed-width C-compatible event structures.
8. Build the first lab using two network namespaces and a veth pair.
9. Initially attach the observer to only one side of the veth pair.
10. Reconstruct approximate TCP connection states in Go.
11. Keep distributed agents and central analytics as future extensions.

---

# 6. Development Principles

- Prefer Go for application code.
- Prefer C for eBPF programs.
- Keep the implementation modular.
- Avoid unnecessary dependencies.
- Avoid introducing infrastructure before it is needed.
- Preserve standalone operation.
- Keep eBPF event structures versioned and compatible.
- Add unit tests for flow tracking and state transitions.
- Add integration tests using Linux network namespaces.
- Make assumptions explicit.
- Document important architecture decisions.
- Do not silently change fundamental architectural choices.

---

# 7. Initial Development Milestones

## Milestone 1: Environment validation

- Verify Go and eBPF toolchain.
- Verify kernel BTF.
- Verify eBPF program loading capability.

## Milestone 2: Network lab

- Create client and server namespaces.
- Connect them using a veth pair.
- Configure IP addresses.
- Verify bidirectional connectivity.

## Milestone 3: First eBPF observer

- Write a minimal TC eBPF program.
- Attach it to the selected interface.
- Observe TCP packets.
- Verify packet metadata.

## Milestone 4: Go event consumer

- Read events from the ring buffer.
- Decode event structures.
- Display observed packets.

## Milestone 5: TCP flow tracker

- Implement five-tuple flow identification.
- Implement TCP state transitions.
- Track directional statistics.
- Implement idle-flow expiration.

## Milestone 6: Local CLI

- Display active flows.
- Add continuous monitoring.
- Add flow details.
- Add statistics and JSON export.

## Milestone 7: Distributed architecture

- Introduce agent identity.
- Define event transport between agents and collector.
- Handle duplicate observations.
- Introduce central aggregation and analytics.

---

# 8. Open Design Questions

These decisions are intentionally deferred:

- Whether to use TC direct-action mode and how to manage TC attachment lifecycle.
- Exact event schema and versioning strategy.
- Whether flow identity should include network namespace, interface, or observation-point context.
- Flow table concurrency and sharding strategy.
- Ring-buffer sizing and backpressure handling.
- Handling packet loss and event loss.
- Distributed duplicate detection.
- Central collector transport protocol.
- Persistence requirements, if any.

Do not assume these decisions are finalized.

---

# 9. Current Project Status

**Status: Initial TC packet event producer and Go ring-buffer reader are implemented; the Go flow processor has not started.**

The eBPF prototype in `src/flow_tuple.bpf.c` emits versioned ring-buffer
metadata for untagged Ethernet IPv4 TCP packets, including IPv4 fragments.
`cmd/networkflowobserver` attaches both TCX directions and prints decoded
events. The build is driven by the root `Makefile`.

The namespace lab and reusable scripts are under `testing/tc-ipv4-tcp-flow/`;
the manual test steps are in `docs/testing/tc-flow-tuple.md`.

The next objective is to add userspace fragment correlation and maintain the
five-tuple flow table with directional statistics and approximate TCP state.

The initial objective remains to observe TCP packets between two Linux
namespaces and display flows through a local Go application without requiring
any external service.
