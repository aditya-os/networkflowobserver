#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "GPL";

#define TC_ACT_OK 0

#define EVENT_VERSION 1
#define EVENT_F_FRAGMENTED (1U << 0)
#define EVENT_F_MORE_FRAGMENTS (1U << 1)
#define EVENT_F_PORTS_VALID (1U << 2)
#define EVENT_F_TCP_FLAGS_VALID (1U << 3)

struct eth_hdr {
	__u8 dst[6];
	__u8 src[6];
	__be16 proto;
};

struct ipv4_hdr {
	__u8 version_ihl;
	__u8 tos;
	__be16 tot_len;
	__be16 id;
	__be16 frag_off;
	__u8 ttl;
	__u8 protocol;
	__be16 check;
	__be32 src;
	__be32 dst;
};

struct tcp_ports {
	__be16 src;
	__be16 dst;
};

/*
 * Version 1 packet metadata ABI. Multi-byte scalar fields are big-endian;
 * IPv4 addresses are kept in their packet byte order. Keep this layout in
 * sync with internal/packet/event.go.
 */
struct packet_event {
	__be64 timestamp_ns;
	__be32 ifindex;
	__be32 frame_len;
	__be32 src_addr;
	__be32 dst_addr;
	__be16 ip_len;
	__be16 fragment_id;
	__be16 fragment_offset;
	__be16 src_port;
	__be16 dst_port;
	__be16 tcp_flags;
	__u8 version;
	__u8 ip_version;
	__u8 ip_protocol;
	__u8 direction;
	__u8 event_flags;
	__u8 reserved[7];
};

_Static_assert(sizeof(struct packet_event) == 48, "packet_event ABI size changed");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} dropped_events SEC(".maps");

static __always_inline void count_dropped_event(void)
{
	__u32 key = 0;
	__u64 *count = bpf_map_lookup_elem(&dropped_events, &key);

	if (count)
		__sync_fetch_and_add(count, 1);
}

static __always_inline int emit_tcp_packet(struct __sk_buff *skb, __u8 direction)
{
	void *data = (void *)(long)skb->data;
	void *end = (void *)(long)skb->data_end;
	struct eth_hdr *eth = data;
	struct ipv4_hdr *ip;
	struct packet_event *event;
	__u32 ip_header_len;
	__u16 ip_len;
	__u16 fragment_field;
	__u16 fragment_offset;
	__u32 tcp_payload_len;
	__u8 event_flags = 0;

	if ((void *)(eth + 1) > end)
		return TC_ACT_OK;

	/* Initial implementation handles untagged Ethernet IPv4 TCP only. */
	if (eth->proto != bpf_htons(0x0800))
		return TC_ACT_OK;

	ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > end)
		return TC_ACT_OK;

	if ((ip->version_ihl >> 4) != 4 || ip->protocol != 6)
		return TC_ACT_OK;

	ip_header_len = (ip->version_ihl & 0x0f) * 4;
	if (ip_header_len < sizeof(*ip) || ip_header_len > 60)
		return TC_ACT_OK;
	if ((void *)ip + ip_header_len > end)
		return TC_ACT_OK;

	ip_len = bpf_ntohs(ip->tot_len);
	if (ip_len < ip_header_len || ip_len > skb->len - sizeof(*eth))
		return TC_ACT_OK;

	fragment_field = bpf_ntohs(ip->frag_off);
	fragment_offset = (fragment_field & 0x1fff) * 8;
	if (fragment_offset != 0 || (fragment_field & 0x2000))
		event_flags |= EVENT_F_FRAGMENTED;
	if (fragment_field & 0x2000)
		event_flags |= EVENT_F_MORE_FRAGMENTS;

	event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
	if (!event) {
		count_dropped_event();
		return TC_ACT_OK;
	}

	__builtin_memset(event, 0, sizeof(*event));
	event->timestamp_ns = bpf_cpu_to_be64(bpf_ktime_get_ns());
	event->ifindex = bpf_htonl(skb->ifindex);
	event->frame_len = bpf_htonl(skb->len);
	event->src_addr = ip->src;
	event->dst_addr = ip->dst;
	event->ip_len = bpf_htons(ip_len);
	event->fragment_id = ip->id;
	event->fragment_offset = bpf_htons(fragment_offset);
	event->version = EVENT_VERSION;
	event->ip_version = 4;
	event->ip_protocol = ip->protocol;
	event->direction = direction;
	event->event_flags = event_flags;

	/* Later IPv4 fragments contain payload, not the beginning of TCP. */
	tcp_payload_len = ip_len - ip_header_len;
	if (fragment_offset == 0) {
		__u8 *tcp = (__u8 *)ip + ip_header_len;

		if (tcp_payload_len >= sizeof(struct tcp_ports) &&
		    (void *)(tcp + sizeof(struct tcp_ports)) <= end) {
			struct tcp_ports *ports = (struct tcp_ports *)tcp;

			event->src_port = ports->src;
			event->dst_port = ports->dst;
			event->event_flags |= EVENT_F_PORTS_VALID;
		}

		/* TCP flags are in bytes 12 and 13 of the TCP header. */
		if (tcp_payload_len >= 14 && (void *)(tcp + 14) <= end) {
			__u16 flags = tcp[13] | ((__u16)(tcp[12] & 1) << 8);

			event->tcp_flags = bpf_htons(flags);
			event->event_flags |= EVENT_F_TCP_FLAGS_VALID;
		}
	}

	bpf_ringbuf_submit(event, 0);
	return TC_ACT_OK;
}

SEC("tc/ingress")
int identify_ingress(struct __sk_buff *skb)
{
	return emit_tcp_packet(skb, 0);
}

SEC("tc/egress")
int identify_egress(struct __sk_buff *skb)
{
	return emit_tcp_packet(skb, 1);
}
