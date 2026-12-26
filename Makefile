CLANG ?= clang
BPFTOOL ?= bpftool
GO ?= go
BUILD_DIR ?= build

BPF_SRC := src/flow_tuple.bpf.c
BPF_OBJ := $(BUILD_DIR)/flow_tuple.bpf.o
GO_BIN := $(BUILD_DIR)/networkflowobserver
VMLINUX_H := $(BUILD_DIR)/vmlinux.h
GO_SOURCES := $(shell find cmd internal -type f -name '*.go' 2>/dev/null)

BPF_ARCH := $(shell uname -m | sed \
	-e 's/x86_64/x86/' \
	-e 's/aarch64/arm64/' \
	-e 's/armv.*/arm/' \
	-e 's/ppc64le/powerpc/' \
	-e 's/s390x/s390/' \
	-e 's/riscv64/riscv/')

.PHONY: all clean check-deps check help

all: $(BPF_OBJ) $(GO_BIN)

help:
	@printf '%s\n' \
		'Targets:' \
		'  all        Build the TC eBPF object and Go event reader (default target)' \
		'  check      Build, run Go unit tests, and check test script syntax' \
		'  help       Show this help message' \
		'  check-deps Check required compiler, bpftool, kernel BTF, and architecture' \
		'  clean      Remove generated files under $(BUILD_DIR)' \
	'' \
		'Variables:' \
		'  CLANG      BPF compiler (default: clang)' \
		'  BPFTOOL    BTF tool (default: bpftool)' \
		'  BUILD_DIR  Output directory (default: build)' \
	'' \
		'Examples:' \
		'  make' \
		'  make clean all' \
		'  make CLANG=clang-18'

check-deps:
	@command -v $(CLANG) >/dev/null || { echo "error: clang is required"; exit 1; }
	@command -v $(BPFTOOL) >/dev/null || { echo "error: bpftool is required"; exit 1; }
	@command -v $(GO) >/dev/null || { echo "error: Go is required"; exit 1; }
	@test -r /sys/kernel/btf/vmlinux || { echo "error: kernel BTF is unavailable at /sys/kernel/btf/vmlinux"; exit 1; }
	@test "$(BPF_ARCH)" != unsupported || { echo "error: unsupported architecture: $$(uname -m)"; exit 1; }

check: check-deps all
	$(GO) test ./...
	bash -n testing/tc-ipv4-tcp-flow/*.sh
	@echo "Build, Go tests, and shell syntax checks passed."

$(BUILD_DIR):
	mkdir -p $@

$(VMLINUX_H): | $(BUILD_DIR) check-deps
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

$(BPF_OBJ): $(BPF_SRC) $(VMLINUX_H) | check-deps
	$(CLANG) -g -O2 -Wall -target bpf \
		-D__TARGET_ARCH_$(BPF_ARCH) \
		-I$(BUILD_DIR) -c $(BPF_SRC) -o $@

$(GO_BIN): go.mod $(BPF_OBJ) $(GO_SOURCES) | $(BUILD_DIR)
	$(GO) build -o $@ ./cmd/networkflowobserver

clean:
	rm -rf $(BUILD_DIR)
