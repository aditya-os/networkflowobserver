package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/aditya-os/networkflowobserver/internal/packet"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
)

func main() {
	log.SetFlags(0)
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ifaceName := flag.String("iface", "", "network interface to observe (required)")
	objectPath := flag.String("object", "build/flow_tuple.bpf.o", "compiled eBPF object path")
	flag.Parse()

	if os.Geteuid() != 0 {
		return errors.New("must run as root (for example, with sudo)")
	}
	if *ifaceName == "" {
		return errors.New("-iface is required")
	}
	iface, err := net.InterfaceByName(*ifaceName)
	if err != nil {
		return fmt.Errorf("find interface %q: %w", *ifaceName, err)
	}

	spec, err := ebpf.LoadCollectionSpec(*objectPath)
	if err != nil {
		return fmt.Errorf("load eBPF object spec %q: %w", *objectPath, err)
	}
	collection, err := ebpf.NewCollection(spec)
	if err != nil {
		return fmt.Errorf("load eBPF object: %w", err)
	}
	defer collection.Close()

	ingress, ok := collection.Programs["identify_ingress"]
	if !ok {
		return errors.New("eBPF object is missing identify_ingress")
	}
	egress, ok := collection.Programs["identify_egress"]
	if !ok {
		return errors.New("eBPF object is missing identify_egress")
	}
	ingressLink, err := link.AttachTCX(link.TCXOptions{
		Interface: iface.Index, Program: ingress, Attach: ebpf.AttachTCXIngress,
	})
	if err != nil {
		return fmt.Errorf("attach ingress to %s: %w", iface.Name, err)
	}
	defer ingressLink.Close()
	egressLink, err := link.AttachTCX(link.TCXOptions{
		Interface: iface.Index, Program: egress, Attach: ebpf.AttachTCXEgress,
	})
	if err != nil {
		return fmt.Errorf("attach egress to %s: %w", iface.Name, err)
	}
	defer egressLink.Close()

	eventsMap, ok := collection.Maps["events"]
	if !ok {
		return errors.New("eBPF object is missing events ring buffer")
	}
	droppedMap, ok := collection.Maps["dropped_events"]
	if !ok {
		return errors.New("eBPF object is missing dropped_events map")
	}
	reader, err := ringbuf.NewReader(eventsMap)
	if err != nil {
		return fmt.Errorf("open BPF ring buffer: %w", err)
	}
	defer reader.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		_ = reader.Close()
	}()

	fmt.Fprintf(os.Stderr, "reading TCP packet events on %s (Ctrl-C to stop)\n", iface.Name)
	var malformed uint64
	for {
		record, err := reader.Read()
		if errors.Is(err, ringbuf.ErrClosed) && ctx.Err() != nil {
			break
		}
		if err != nil {
			return fmt.Errorf("read BPF ring buffer: %w", err)
		}
		event, err := packet.Decode(record.RawSample)
		if err != nil {
			malformed++
			fmt.Fprintf(os.Stderr, "discarding malformed packet event: %v\n", err)
			continue
		}
		if _, err := fmt.Fprintln(os.Stdout, event.String()); err != nil {
			return fmt.Errorf("write packet event: %w", err)
		}
	}

	var key uint32
	var dropped uint64
	if err := droppedMap.Lookup(&key, &dropped); err != nil {
		return fmt.Errorf("read dropped-event counter: %w", err)
	}
	fmt.Fprintf(os.Stderr, "ring buffer events dropped: %d; malformed events: %d\n", dropped, malformed)
	return nil
}
