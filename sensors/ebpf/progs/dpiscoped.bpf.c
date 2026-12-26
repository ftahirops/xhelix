// SPDX-License-Identifier: GPL-2.0
/* Scoped TLS ClientHello capture (sensors/dpiscoped).
 *
 * In scoped mode (sensors.ebpf.scope: workloads) the host-wide AF_PACKET
 * reader is replaced by this program: it looks at the FIRST bytes a process
 * hands to tcp_sendmsg() and, only when the sender is inside a registered
 * workload's cage slice, the connection goes to TCP/443 and the buffer starts
 * with a TLS ClientHello record, copies up to DPIS_MAX bytes of that record
 * plus the socket's 4-tuple to a ring buffer.
 *
 * Why tcp_sendmsg and not a per-cgroup cgroup_skb/egress program: the cage
 * (pkg/egressguard) already owns the cgroup_skb/egress hook of every armed
 * slice and proves, fail closed, that EXACTLY ONE program is effective there
 * (observeHookProgramIDsLocked). A second egress program, or one attached to
 * an ancestor, makes that proof fail. See docs in sensors/dpiscoped/doc.go.
 *
 * Membership uses the sensor's own xh_scope map (cage-slice cgroup id ->
 * workload index, kept current by the cgroup_mkdir hook of xhelix-progs.o).
 * The loader REPLACES this object's copy of xh_scope / xh_scope_mode with the
 * live maps, so there is one source of truth.
 *
 * Memory is bounded: no per-flow kernel state at all, a fixed ring, a fixed
 * per-workload accounting entry (<= 1024 workloads), and a per-workload
 * events-per-second budget so one workload cannot starve the others.
 */
#include "headers/vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#define DPIS_SCOPE_LEVEL 2 /* /xhelix.slice/xhelix-<name>.slice (root = 0) */
#define DPIS_MAX 1024      /* bytes of the ClientHello record kept */
#define DPIS_PORT 443

/* Must stay identical to xhelix-progs.o (the loader checks and replaces). */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u32);
} xh_scope_mode SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, __u32);
} xh_scope SEC(".maps");

/* Per workload (key = cage slice cgroup id). Every counter is exact. */
struct dpis_acct {
    __u64 seen;        /* ClientHello sends of this workload that matched */
    __u64 emitted;     /* of those, written to the ring */
    __u64 lost;        /* of those, not written: ring full */
    __u64 ratelimited; /* of those, not written: per-second budget spent */
    __u64 readfail;    /* of those, not written: user buffer unreadable */
    __u64 win_sec;     /* budget window (boot seconds) */
    __u32 win_n;
    __u32 _pad;
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, struct dpis_acct);
} dpis_acct SEC(".maps");

/* [0] tcp_sendmsg calls seen by the program, [1] of those outside any
   registered slice (returned after one lookup), [2] in a registered slice,
   [3] ClientHellos of a registered slice that could not be accounted because
   dpis_acct is full (userspace prunes retired slices; this must stay 0). */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} dpis_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 512 * 1024);
} dpis_ring SEC(".maps");

const volatile __u32 dpis_rate = 2000; /* ClientHellos per second per workload */

struct dpis_ev {
    __u64 slice;
    __u32 pid;
    __u32 len;
    __u16 sport;
    __u16 dport; /* host order */
    __u16 family;
    __u16 _pad;
    __u8  daddr[16];
    __u8  data[DPIS_MAX];
};

static __always_inline void dpis_stat(__u32 idx) {
    __u64 *v = bpf_map_lookup_elem(&dpis_stats, &idx);
    if (v) (*v)++;
}

/* The first user buffer of the send: ITER_UBUF (0) is the common single
   buffer case, ITER_IOVEC (1) the writev/sendmsg case. Kernel buffers are
   skipped. Returns the user pointer and the bytes available in it. */
static __always_inline const void *dpis_first_buf(struct msghdr *msg, __u64 *avail) {
    __u8 it = 0;
    BPF_CORE_READ_INTO(&it, msg, msg_iter.iter_type);
    __u64 off = 0;
    BPF_CORE_READ_INTO(&off, msg, msg_iter.iov_offset);
    const void *base = 0;
    __u64 n = 0;
    if (it == 0) {
        BPF_CORE_READ_INTO(&base, msg, msg_iter.__ubuf_iovec.iov_base);
        BPF_CORE_READ_INTO(&n, msg, msg_iter.count);
    } else if (it == 1) {
        const struct iovec *iov = 0;
        BPF_CORE_READ_INTO(&iov, msg, msg_iter.__iov);
        if (!iov) return 0;
        BPF_CORE_READ_INTO(&base, iov, iov_base);
        BPF_CORE_READ_INTO(&n, iov, iov_len);
    } else {
        return 0;
    }
    if (!base || off >= n) return 0;
    *avail = n - off;
    return (const void *)((__u64)base + off);
}

SEC("fentry/tcp_sendmsg")
int BPF_PROG(dpis_tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size)
{
    dpis_stat(0);
    /* 1. Registered workload? One ancestor lookup + one hash lookup: this is
          the whole cost for every other process on the host. */
    __u32 zero = 0;
    __u32 *mode = bpf_map_lookup_elem(&xh_scope_mode, &zero);
    if (!mode || !*mode) /* not scoped: capture nothing (fail closed) */
        return 0;
    __u64 id = bpf_get_current_ancestor_cgroup_id(DPIS_SCOPE_LEVEL);
    if (!id || !bpf_map_lookup_elem(&xh_scope, &id)) {
        dpis_stat(1);
        return 0;
    }
    dpis_stat(2);

    /* 2. A ClientHello? record type 0x16, version 3.x, handshake type 1. */
    __u64 avail = 0;
    const void *ubuf = dpis_first_buf(msg, &avail);
    if (!ubuf || avail < 6)
        return 0;
    __u8 head[6] = {0};
    if (bpf_probe_read_user(head, 6, ubuf) < 0)
        return 0;
    if (head[0] != 0x16 || head[1] != 3 || head[2] > 4 || head[5] != 1)
        return 0;

    /* 3. TCP/443 only (parity with the AF_PACKET reader). */
    __u16 dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    __u16 sport = BPF_CORE_READ(sk, __sk_common.skc_num);
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (dport != DPIS_PORT || !sport)
        return 0;
    if (family != 2 /* AF_INET */ && family != 10 /* AF_INET6 */)
        return 0;

    /* 4. Per-workload accounting + budget. The entry is created here on
          first sight (bounded by xh_scope's 1024 slices). */
    struct dpis_acct *a = bpf_map_lookup_elem(&dpis_acct, &id);
    if (!a) {
        struct dpis_acct init = {};
        bpf_map_update_elem(&dpis_acct, &id, &init, BPF_NOEXIST);
        a = bpf_map_lookup_elem(&dpis_acct, &id);
        if (!a) {
            dpis_stat(3);
            return 0;
        }
    }
    __sync_fetch_and_add(&a->seen, 1);
    __u64 sec = bpf_ktime_get_ns() / 1000000000ULL;
    if (a->win_sec != sec) {
        a->win_sec = sec;
        a->win_n = 0;
    }
    if (a->win_n >= dpis_rate) {
        __sync_fetch_and_add(&a->ratelimited, 1);
        return 0;
    }
    a->win_n++;

    struct dpis_ev *ev = bpf_ringbuf_reserve(&dpis_ring, sizeof(*ev), 0);
    if (!ev) {
        __sync_fetch_and_add(&a->lost, 1);
        return 0;
    }
    ev->slice = id;
    ev->pid = bpf_get_current_pid_tgid() >> 32;
    ev->sport = sport;
    ev->dport = dport;
    ev->family = family;
    ev->_pad = 0;
    __builtin_memset(ev->daddr, 0, sizeof(ev->daddr));
    if (family == 2) {
        __u32 d4 = BPF_CORE_READ(sk, __sk_common.skc_daddr);
        __builtin_memcpy(ev->daddr, &d4, 4);
    } else {
        struct in6_addr d6 = BPF_CORE_READ(sk, __sk_common.skc_v6_daddr);
        __builtin_memcpy(ev->daddr, &d6, 16);
    }
    __u32 n = avail > DPIS_MAX ? DPIS_MAX : (__u32)avail;
    if (n > DPIS_MAX) n = DPIS_MAX; /* verifier bound */
    if (bpf_probe_read_user(ev->data, n, ubuf) < 0) {
        bpf_ringbuf_discard(ev, 0);
        __sync_fetch_and_add(&a->readfail, 1);
        return 0;
    }
    ev->len = n;
    bpf_ringbuf_submit(ev, 0);
    __sync_fetch_and_add(&a->emitted, 1);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
