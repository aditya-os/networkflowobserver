#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "GPL";

/* TC_ACT_OK: allow the packet to continue through the network stack. */
#define TC_ACT_OK 0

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

struct tcp_hdr {
	__be16 src_port;
	__be16 dst_port;
};

static __always_inline int print_tcp_tuple(struct __sk_buff *skb, int direction)
{
	void *data = (void *)(long)skb->data;
	void *end = (void *)(long)skb->data_end;
	struct eth_hdr *eth = data;
	struct ipv4_hdr *ip;
	struct tcp_hdr *tcp;
	__u32 ip_header_len;

	if ((void *)(eth + 1) > end)
		return TC_ACT_OK;

	/* First version: untagged Ethernet carrying IPv4. */
	if (eth->proto != bpf_htons(0x0800))
		return TC_ACT_OK;

	ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > end)
		return TC_ACT_OK;

	if ((ip->version_ihl >> 4) != 4 || ip->protocol != 6)
		return TC_ACT_OK;

	ip_header_len = (ip->version_ihl & 0x0f) * 4;
	if (ip_header_len < sizeof(*ip))
		return TC_ACT_OK;

	tcp = (void *)ip + ip_header_len;
	if ((void *)(tcp + 1) > end)
		return TC_ACT_OK;

	/* Tuple fields: source IP/port, destination IP/port, protocol (TCP). */
	bpf_printk("dir=%d TCP %pI4:%u -> %pI4:%u", direction,
		   &ip->src, bpf_ntohs(tcp->src_port),
		   &ip->dst, bpf_ntohs(tcp->dst_port));

	return TC_ACT_OK;
}

SEC("tc/ingress")
int identify_ingress(struct __sk_buff *skb)
{
	return print_tcp_tuple(skb, 0);
}

SEC("tc/egress")
int identify_egress(struct __sk_buff *skb)
{
	return print_tcp_tuple(skb, 1);
}
