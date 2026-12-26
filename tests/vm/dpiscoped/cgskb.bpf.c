// SPDX-License-Identifier: GPL-2.0
/* VM-only experiment (design question of sensors/dpiscoped): does a
   cgroup_skb/egress program see the TLS ClientHello of a connected socket on
   kernel 6.8? Counts, per packet of the cgroup it is attached to:
   [0] all packets, [1] TCP to port 443, [2] ... with payload,
   [3] payload is a ClientHello (0x16 0x03 x x x 0x01),
   [4] of those, skb->len > bytes in the linear area (non-linear / GSO),
   [5] max skb->len of a ClientHello packet. */
#include "../../../sensors/ebpf/progs/headers/vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 8);
    __type(key, __u32);
    __type(value, __u64);
} cgskb_stats SEC(".maps");

static __always_inline void bump(__u32 i, __u64 by) {
    __u64 *v = bpf_map_lookup_elem(&cgskb_stats, &i);
    if (v) *v += by;
}

SEC("cgroup_skb/egress")
int cgskb(struct __sk_buff *skb)
{
    bump(0, 1);
    __u32 off;
    __u8 b0 = 0;
    if (bpf_skb_load_bytes(skb, 0, &b0, 1) < 0)
        return 1;
    if ((b0 >> 4) == 4) {
        __u8 proto = 0;
        if (bpf_skb_load_bytes(skb, 9, &proto, 1) < 0 || proto != 6)
            return 1;
        off = (b0 & 0xf) * 4;
    } else if ((b0 >> 4) == 6) {
        __u8 nh = 0;
        if (bpf_skb_load_bytes(skb, 6, &nh, 1) < 0 || nh != 6)
            return 1;
        off = 40;
    } else {
        return 1;
    }
    __u16 dport = 0;
    if (bpf_skb_load_bytes(skb, off + 2, &dport, 2) < 0 || bpf_ntohs(dport) != 443)
        return 1;
    bump(1, 1);
    __u8 doff = 0;
    if (bpf_skb_load_bytes(skb, off + 12, &doff, 1) < 0)
        return 1;
    __u32 pay = off + (doff >> 4) * 4;
    if (skb->len <= pay)
        return 1;
    bump(2, 1);
    __u8 h[6] = {0};
    if (bpf_skb_load_bytes(skb, pay, h, 6) < 0)
        return 1;
    if (h[0] == 0x16 && h[1] == 3 && h[5] == 1) {
        bump(3, 1);
        if (skb->data_end - skb->data < skb->len)
            bump(4, 1);
        __u32 k = 5;
        __u64 *m = bpf_map_lookup_elem(&cgskb_stats, &k);
        if (m && *m < skb->len) *m = skb->len;
    }
    return 1;
}

char LICENSE[] SEC("license") = "GPL";
