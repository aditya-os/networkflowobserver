# Repository guidance

networkflowobserver is a Linux network observer. The current prototype uses C eBPF
programs attached to TC ingress and egress; the planned userspace flow
processor is written in Go. See `docs/architecture/projectPlan.md` for the
architecture and milestones.

## Build and test

- `make` builds `build/flow_tuple.bpf.o` and `build/networkflowobserver` using
  the running kernel's BTF, clang, and Go. The Go reader uses
  `github.com/cilium/ebpf` and its ringbuf package.
- `make help` lists the available Make targets.
- `make check` builds both programs, runs Go unit tests, and checks the test
  shell scripts' syntax.
- CI runs `make check` on pushes and pull requests.
- The manual TC namespace test is documented in
  `docs/testing/tc-flow-tuple.md`.
- The reusable test scripts are in `testing/tc-ipv4-tcp-flow/`. Run
  `setup.sh`, then `run.sh` or follow the manual steps in the testing guide,
  and run `cleanup.sh` afterward. These scripts need root privileges and
  create named network namespaces.

The current BPF prototype emits metadata for untagged Ethernet IPv4 TCP
packets through a ring buffer. It records fragment metadata and marks ports
and TCP flags unavailable on later fragments. The Go reader attaches TCX
ingress and egress, decodes the event ABI, and prints events. It does not yet
maintain flows, handle IPv6, or send packet payloads. Keep documentation and
test expectations aligned with the implemented behavior.

## Functional changes and review

Before completing a functional change, and when preparing a commit or pull
request:

1. Run `make check`. For changes to packet parsing, TC attachment, or observed
   behavior, also run the namespace integration test when the environment
   permits; report clearly if it could not be run.
2. Update the relevant user-facing or testing documentation when commands,
   behavior, output, limitations, or test setup change. Keep
   `docs/testing/tc-flow-tuple.md` and
   `testing/tc-ipv4-tcp-flow/README.md` aligned with the scripts.
3. If a design decision, component boundary, or project milestone changes,
   update `docs/architecture/projectPlan.md` in the same change.
4. Update this file when repository-wide build, test, architecture, or
   contribution instructions change.
5. In the commit or pull request description, summarize functional behavior,
   the checks run and their results, and the documentation updated (or why no
   documentation change was needed).

Keep the eBPF packet observer and userspace flow processing responsibilities
separate as described in the project plan. Do not silently change a
fundamental architecture decision; document the change in the project plan.
