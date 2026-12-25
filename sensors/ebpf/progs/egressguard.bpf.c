// SPDX-License-Identifier: GPL-2.0
/* Exact-match, expiring egress denylist. Kept in its own ELF object so the
 * optional cgroup hooks do not change the main sensor object's load path. */
#include "headers/vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif

struct egress_deny_key {
	__u64 cgroup_id;
	__u32 family;
	__u32 protocol;
	__u32 user_port;
	__u32 pad;
	__u32 user_ip4;
	__u32 user_ip6[4];
	/* Explicitly initialize the ABI's four-byte alignment tail padding. BPF
	 * map keys include those bytes, so implicit C padding cannot be left dirty. */
	__u32 tail_pad;
};

struct egress_deny_value {
	__u64 expires_at_ns;
};

/* A policy row is installed as CLOSED before hooks become usable. Userspace
 * fills a new allow generation and switches to ACTIVE only after validating
 * every row. Any present non-active or malformed row denies all egress. */
struct egress_policy_state {
	__u64 generation;
	__u32 state;
	__u32 pad;
};

struct egress_allow_value {
	__u64 generation;
};

#define EGRESS_POLICY_CLOSED 1
#define EGRESS_POLICY_ACTIVE 2

#define EGRESS_ANCESTOR_SCAN 64

_Static_assert(sizeof(struct egress_deny_key) == 48, "egress deny key ABI must be 48 bytes");
_Static_assert(sizeof(struct egress_deny_value) == 8, "egress deny value ABI must be 8 bytes");
_Static_assert(sizeof(struct egress_policy_state) == 16, "egress policy state ABI must be 16 bytes");
_Static_assert(sizeof(struct egress_allow_value) == 8, "egress allow value ABI must be 8 bytes");

/* Cage verdict accounting (deny marker). Every decision of the connect,
 * sendmsg and bind hooks that was taken under an armed policy is counted per
 * (policy owner cgroup, family, protocol, port, destination), so userspace
 * can attribute a denial to a workload and a tuple, and can tell a tuple that
 * was only ever denied from one that also succeeded (learning must not learn
 * the former). "owner" is the cgroup whose policy or deny row decided, i.e.
 * the cage slice (a workload's process may sit in a child cgroup).
 *
 *   xh_egress_denied   LRU hash: unique destinations are attacker controlled,
 *                      so this map must never fill up and must never stop
 *                      recording; the price is that cold tuples can be
 *                      evicted. Evictions are visible: userspace compares the
 *                      exact per-owner total with the sum of tuple counts.
 *   xh_egress_allowed  plain hash: written only on a hit of an explicit allow
 *                      row, so it is bounded by the allow set, not by traffic.
 *   xh_egress_deny_total exact per-owner denied count; never evicts for the
 *                      tuple flood. A failed insert is counted in
 *                      xh_egress_stat_lost, never ignored silently.
 * Port is host byte order; an IPv4 address is in ip[0] (network byte order
 * bytes), IPv6 fills ip[0..3]. kind 1 = connect/sendmsg, 2 = bind (ip zero). */
#define EGRESS_STAT_EGRESS 1
#define EGRESS_STAT_BIND 2
#define EGRESS_STAT_PEER 3 /* inbound TCP connection refused by peer rules; ip = peer, port = local port */

struct egress_stat_key {
	__u64 owner;
	__u32 family;
	__u32 protocol;
	__u32 port;
	__u32 kind;
	__u32 ip[4];
};

struct egress_stat_val {
	__u64 count;
	__u64 first_ns;
	__u64 last_ns;
};

_Static_assert(sizeof(struct egress_stat_key) == 40, "egress stat key ABI must be 40 bytes");
_Static_assert(sizeof(struct egress_stat_val) == 24, "egress stat value ABI must be 24 bytes");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct egress_stat_key);
	__type(value, struct egress_stat_val);
} xh_egress_denied SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 32768);
	__type(key, struct egress_stat_key);
	__type(value, struct egress_stat_val);
} xh_egress_allowed SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, __u64);
	__type(value, struct egress_stat_val);
} xh_egress_deny_total SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} xh_egress_stat_lost SEC(".maps");

static __always_inline void stat_lost(void)
{
	__u32 zero = 0;
	__u64 *lost = bpf_map_lookup_elem(&xh_egress_stat_lost, &zero);
	if (lost)
		__sync_fetch_and_add(lost, 1);
}

#define STAT_BUMP(NAME, KEYP, NOW)                                                   \
	do {                                                                         \
		struct egress_stat_val *v_ = bpf_map_lookup_elem(&NAME, KEYP);       \
		if (v_) {                                                            \
			__sync_fetch_and_add(&v_->count, 1);                         \
			v_->last_ns = (NOW);                                         \
		} else {                                                             \
			struct egress_stat_val init_ = { 1, (NOW), (NOW) };          \
			if (bpf_map_update_elem(&NAME, KEYP, &init_, BPF_NOEXIST)) { \
				v_ = bpf_map_lookup_elem(&NAME, KEYP);               \
				if (v_) {                                            \
					__sync_fetch_and_add(&v_->count, 1);         \
					v_->last_ns = (NOW);                         \
				} else {                                             \
					stat_lost();                                 \
				}                                                    \
			}                                                            \
		}                                                                    \
	} while (0)

static __always_inline void stat_account(struct egress_stat_key *sk, int allowed)
{
	__u64 now = bpf_ktime_get_ns();
	if (allowed) {
		STAT_BUMP(xh_egress_allowed, sk, now);
		return;
	}
	STAT_BUMP(xh_egress_denied, sk, now);
	__u64 owner = sk->owner;
	STAT_BUMP(xh_egress_deny_total, &owner, now);
}

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 32768);
	__type(key, struct egress_deny_key);
	__type(value, struct egress_deny_value);
} xh_egress_denies SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, struct egress_policy_state);
} xh_egress_policies SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 32768);
	__type(key, struct egress_deny_key);
	__type(value, struct egress_allow_value);
} xh_egress_allows SEC(".maps");

/* Per-socket mark for TCP connections a caged server ACCEPTED (set by
 * xh_egress_sockops on PASSIVE_ESTABLISHED). Reply packets on such sockets
 * are inbound-initiated, so they skip the default-deny allow-tuple lookup in
 * the packet hook. Deny rows and CLOSED/malformed policy still apply.
 * VM-proven: tests/vm/replyproto (docs/NETWORK_ISOLATION_AUDIT_2026-11-29.md §9). */
#define EGRESS_INBOUND_MARK 1

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u32);
} xh_egress_inbound SEC(".maps");


/* Inbound (bind) policy. A cage whose cgroup has a row here may bind() only
 * the (protocol, port) pairs listed for its generation; everything else gets
 * EPERM. Same CLOSED/ACTIVE generation protocol as the egress policy. A cgroup
 * with no row is not inbound-enforced. The port key is host byte order. */
struct egress_bind_key {
	__u64 cgroup_id;
	__u32 protocol;
	__u32 port;
};

_Static_assert(sizeof(struct egress_bind_key) == 16, "egress bind key ABI must be 16 bytes");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, struct egress_policy_state);
} xh_bind_policies SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct egress_bind_key);
	__type(value, struct egress_allow_value);
} xh_bind_ports SEC(".maps");

/* 0x0000ffff in network byte order: the third word of ::ffff:a.b.c.d. */
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define EGRESS_V4MAPPED_WORD 0xffff0000U
#else
#define EGRESS_V4MAPPED_WORD 0x0000ffffU
#endif

/* An AF_INET6 socket addressing ::ffff:a.b.c.d talks IPv4 to a.b.c.d (the
 * packet hook then sees an IPv4 packet). Judge it as that IPv4 destination,
 * so one IPv4 allow or deny row covers both spellings. Without this an IPv4
 * allow never matched a dual-stack socket (fail closed: the destination was
 * unusable for runtimes that use dual-stack sockets), and an IPv4 deny row
 * was not matched at connect time. Userspace already unmaps endpoint keys. */
static __always_inline void egress_normalize_mapped(struct egress_deny_key *key)
{
	if (key->family != AF_INET6 || key->user_ip6[0] || key->user_ip6[1] ||
	    key->user_ip6[2] != EGRESS_V4MAPPED_WORD)
		return;
	key->family = AF_INET;
	key->user_ip4 = key->user_ip6[3];
	key->user_ip6[0] = 0;
	key->user_ip6[1] = 0;
	key->user_ip6[2] = 0;
	key->user_ip6[3] = 0;
}

/* *owner receives the cgroup whose row decided (the deny row, the policy that
 * refused, or the first policy that allowed); 0 when no policy applied. */
static __always_inline int egress_allowed(struct egress_deny_key *key, __u64 *owner)
{
	__u64 allow_owner = 0;
	struct egress_deny_key candidate = *key;
	__u64 now = bpf_ktime_get_ns();
	for (int level = 0; level < EGRESS_ANCESTOR_SCAN; level++) {
		__u64 cgroup_id = bpf_get_current_ancestor_cgroup_id(level);
		if (!cgroup_id) {
			*owner = allow_owner;
			return 1;
		}
		candidate.cgroup_id = cgroup_id;
		struct egress_deny_value *value = bpf_map_lookup_elem(&xh_egress_denies, &candidate);
		if (value && value->expires_at_ns > now) {
			*owner = cgroup_id;
			return 0;
		}
		struct egress_policy_state *policy = bpf_map_lookup_elem(&xh_egress_policies, &cgroup_id);
		if (policy) {
			struct egress_policy_state snapshot = *policy;
			if (snapshot.state != EGRESS_POLICY_ACTIVE || !snapshot.generation || snapshot.pad) {
				*owner = cgroup_id;
				return 0;
			}
			/* Allow rows are generation-scoped: the key tail carries the low 32
			 * bits of the generation, so two generations of one cgroup coexist
			 * while userspace swaps an ACTIVE allow set (ReplaceWorkloadAllows).
			 * The value still carries the full generation. */
			struct egress_deny_key allow_key = candidate;
			allow_key.tail_pad = (__u32)snapshot.generation;
			struct egress_allow_value *allow = bpf_map_lookup_elem(&xh_egress_allows, &allow_key);
			if (!allow || allow->generation != snapshot.generation) {
				*owner = cgroup_id;
				return 0;
			}
			struct egress_policy_state *confirm = bpf_map_lookup_elem(&xh_egress_policies, &cgroup_id);
			if (!confirm || confirm->state != snapshot.state || confirm->generation != snapshot.generation || confirm->pad) {
				*owner = cgroup_id;
				return 0;
			}
			if (!allow_owner)
				allow_owner = cgroup_id;
			/* Continue up the hierarchy: a parent policy or deny must also
			 * authorize this tuple. A child allow never overrides its parent. */
		}
		/* Expired deny matches allow at this scope, but an ancestor may still
		 * contain a live deny or an active default-deny policy. */
	}
	/* A hierarchy deeper than our bounded scan is not safe to allow. */
	if (bpf_get_current_ancestor_cgroup_id(EGRESS_ANCESTOR_SCAN)) {
		*owner = key->cgroup_id;
		return 0;
	}
	*owner = allow_owner;
	return 1;
}

/* The connect/sendmsg verdict plus its accounting. Decisions under no policy
 * (owner 0) are not counted: the hooks run for cgroups with only a temporary
 * deny row or none, and counting those would make the allowed path pay for
 * traffic nobody asked about. */
static __always_inline int egress_judge(struct egress_deny_key *key)
{
	__u64 owner = 0;
	int ok = egress_allowed(key, &owner);
	if (owner) {
		struct egress_stat_key sk = {
			.owner = owner,
			.family = key->family,
			.protocol = key->protocol,
			.port = bpf_ntohs((__u16)key->user_port),
			.kind = EGRESS_STAT_EGRESS,
		};
		if (key->family == AF_INET) {
			sk.ip[0] = key->user_ip4;
		} else {
			sk.ip[0] = key->user_ip6[0];
			sk.ip[1] = key->user_ip6[1];
			sk.ip[2] = key->user_ip6[2];
			sk.ip[3] = key->user_ip6[3];
		}
#ifndef XH_NO_STATS /* overhead A/B only (tests/vm/deny): never defined in a shipped build */
		stat_account(&sk, ok);
#endif
	}
	return ok;
}

/* Packet hooks cover already-connected sockets and raw sockets that emit a
 * TCP/UDP packet. The socket cgroup is kernel-owned and remains stable when a
 * process inherits the socket or later moves cgroups. A zero socket cgroup ID
 * is unidentifiable; the hook is attached only beneath an explicitly reserved
 * cgroup, so fail closed there rather than falling back to current task state.
 */
static __always_inline int egress_allowed_skb(struct __sk_buff *skb,
						     struct egress_deny_key *key,
						     int inbound)
{
	__u64 now = bpf_ktime_get_ns();
	int saw_cgroup = 0;
	for (int level = 0; level < EGRESS_ANCESTOR_SCAN; level++) {
		__u64 cgroup_id = bpf_skb_ancestor_cgroup_id(skb, level);
		if (!cgroup_id)
			return saw_cgroup ? 1 : 0;
		saw_cgroup = 1;
		key->cgroup_id = cgroup_id;
		struct egress_deny_value *value = bpf_map_lookup_elem(&xh_egress_denies, key);
		if (value && value->expires_at_ns > now)
			return 0;
		struct egress_policy_state *policy = bpf_map_lookup_elem(&xh_egress_policies, &cgroup_id);
		if (policy) {
			struct egress_policy_state snapshot = *policy;
			if (snapshot.state != EGRESS_POLICY_ACTIVE || !snapshot.generation || snapshot.pad)
				return 0;
			/* Inbound-accepted TCP replies are not cage-initiated egress, so
			 * they need no allow tuple; an ACTIVE policy is still required. */
			if (!inbound) {
				struct egress_deny_key allow_key = *key;
				allow_key.tail_pad = (__u32)snapshot.generation;
				struct egress_allow_value *allow = bpf_map_lookup_elem(&xh_egress_allows, &allow_key);
				if (!allow || allow->generation != snapshot.generation)
					return 0;
			}
			struct egress_policy_state *confirm = bpf_map_lookup_elem(&xh_egress_policies, &cgroup_id);
			if (!confirm || confirm->state != snapshot.state || confirm->generation != snapshot.generation || confirm->pad)
				return 0;
			/* Parent policy and deny rows still constrain this socket. */
		}
	}
	return 0;
}

static __always_inline int egress_policy_present_skb(struct __sk_buff *skb)
{
	int saw_cgroup = 0;
	for (int level = 0; level < EGRESS_ANCESTOR_SCAN; level++) {
		__u64 cgroup_id = bpf_skb_ancestor_cgroup_id(skb, level);
		if (!cgroup_id)
			return 0;
		saw_cgroup = 1;
		if (bpf_map_lookup_elem(&xh_egress_policies, &cgroup_id))
			return 1;
	}
	return saw_cgroup && bpf_skb_ancestor_cgroup_id(skb, EGRESS_ANCESTOR_SCAN);
}

static __always_inline int egress_skb_endpoint(struct __sk_buff *skb,
						       struct egress_deny_key *key)
{
	__u8 first[40] = {};
	if (bpf_skb_load_bytes_relative(skb, 0, first, 1, BPF_HDR_START_NET))
		return -1;
	__u8 version = first[0] >> 4;
	if (version == 4) {
		if (bpf_skb_load_bytes_relative(skb, 0, first, 20, BPF_HDR_START_NET))
			return -1;
		__u32 ihl = (__u32)(first[0] & 0x0f) * 4;
		if (ihl < 20 || ihl > 60)
			return -1;
		__u8 protocol = first[9];
		if (protocol != 6 && protocol != 17)
			return 0;
		/* Non-initial fragments do not carry a transport destination port. */
		if ((first[6] & 0x1f) || first[7])
			return -1;
		key->family = AF_INET;
		key->protocol = protocol;
		__builtin_memcpy(&key->user_ip4, &first[16], 4);
		if (bpf_skb_load_bytes_relative(skb, ihl + 2, &key->user_port, 2, BPF_HDR_START_NET))
			return -1;
		return 1;
	}
	if (version != 6)
		return -1;
	if (bpf_skb_load_bytes_relative(skb, 0, first, 40, BPF_HDR_START_NET))
		return -1;
	__builtin_memcpy(key->user_ip6, &first[24], 16);
	__u8 next = first[6];
	__u32 offset = 40;
	/* Bound extension-header traversal and fail closed if we cannot locate L4.
	 * Standard Hop-by-Hop, Routing, Destination, Fragment and AH headers are
	 * supported. Unknown chains are dropped only in the explicitly protected
	 * cgroup subtree.
	 */
#pragma unroll
	for (int i = 0; i < 6; i++) {
		if (next == 6 || next == 17) {
			key->family = AF_INET6;
			key->protocol = next;
			if (bpf_skb_load_bytes_relative(skb, offset + 2, &key->user_port, 2, BPF_HDR_START_NET))
				return -1;
			return 1;
		}
		if (next == 44) {
			__u8 frag[8] = {};
			if (bpf_skb_load_bytes_relative(skb, offset, frag, 8, BPF_HDR_START_NET))
				return -1;
			if ((frag[2] & 0xf8) || frag[3])
				return -1;
			next = frag[0];
			offset += 8;
			continue;
		}
		if (next == 0 || next == 43 || next == 60 || next == 51 ||
		    next == 135 || next == 139 || next == 140) {
			__u8 ext[2] = {};
			if (bpf_skb_load_bytes_relative(skb, offset, ext, 2, BPF_HDR_START_NET))
				return -1;
			__u32 length = next == 51 ? ((__u32)ext[1] + 2) * 4 : ((__u32)ext[1] + 1) * 8;
			if (length < 8 || offset + length > 2048)
				return -1;
			next = ext[0];
			offset += length;
			continue;
		}
		/* These are known non-TCP/UDP next-header values. They have no
		 * endpoint representation in this policy. Unknown values may be a
		 * future extension header hiding TCP/UDP, so fail closed.
		 */
		if (next == 50 || next == 58 || next == 59)
			return 0;
		return -1;
	}
	return -1;
}

/* 1 when the local TCP port may accept inbound connections under the cage's
 * bind policy, or when no bind policy governs the cage (legacy egress-only
 * cage: behaviour unchanged). 0 for a closed policy or an unlisted port. */
static __always_inline __attribute__((unused)) int inbound_port_listed(struct __sk_buff *skb, __u32 port)
{
	for (int level = 0; level < EGRESS_ANCESTOR_SCAN; level++) {
		__u64 cgroup_id = bpf_skb_ancestor_cgroup_id(skb, level);
		if (!cgroup_id)
			return 1;
		struct egress_policy_state *policy = bpf_map_lookup_elem(&xh_bind_policies, &cgroup_id);
		if (!policy)
			continue;
		struct egress_policy_state snapshot = *policy;
		if (snapshot.state != EGRESS_POLICY_ACTIVE || !snapshot.generation || snapshot.pad)
			return 0;
		struct egress_bind_key key = { .cgroup_id = cgroup_id, .protocol = 6, .port = port };
		struct egress_allow_value *allow = bpf_map_lookup_elem(&xh_bind_ports, &key);
		if (!allow || allow->generation != snapshot.generation)
			return 0;
	}
	return 1;
}

/* A TCP packet is inbound-initiated when it comes from a LISTEN socket
 * (SYN-ACK/RST answering a peer SYN; on 6.8 the SYN-ACK is attributed to the
 * listener's full socket, see ERRORS.md 2026-11-29) or from a socket marked
 * by xh_egress_sockops as passively established. Everything else, including
 * raw sockets and cage-initiated connects, is not inbound. */
static __always_inline int egress_skb_inbound(struct __sk_buff *skb,
					      struct egress_deny_key *key)
{
	if (key->protocol != 6)
		return 0;
	struct bpf_sock *sk = skb->sk;
	if (!sk)
		return 0;
	struct bpf_sock *full = bpf_sk_fullsock(sk);
	if (!full || full->protocol != 6)
		return 0;
	/* A listener on a port the policy never listed (listen() without bind()
	 * autobinds an ephemeral port and runs no bind hook) must not get the
	 * inbound exemption: its SYN-ACK then meets the allow-tuple check and is
	 * dropped. Applies only to cages with an ACTIVE bind policy. */
#ifndef XH_TEST_NO_PORT_CHECK /* failing-first proof only (tests/vm/enf): never defined in a shipped build */
	if (!inbound_port_listed(skb, full->src_port))
		return 0;
#endif
	if (full->state == BPF_TCP_LISTEN)
		return 1;
	__u32 *mark = bpf_sk_storage_get(&xh_egress_inbound, full, 0, 0);
	return mark && *mark == EGRESS_INBOUND_MARK;
}

SEC("cgroup_skb/egress")
int xh_egress_skb(struct __sk_buff *skb)
{
	struct egress_deny_key key = {};
	int parsed = egress_skb_endpoint(skb, &key);
	if (!bpf_skb_cgroup_id(skb))
		return 0;
	if (parsed <= 0)
		return egress_policy_present_skb(skb) ? 0 : (parsed == 0 ? 1 : 0);
	return egress_allowed_skb(skb, &key, egress_skb_inbound(skb, &key));
}

/* Marks TCP sockets accepted by a caged listener (3WHS completed on a
 * passive open). Attached only beneath the dedicated cgroup root. */
SEC("sockops")
int xh_egress_sockops(struct bpf_sock_ops *skops)
{
	if (skops->op != BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB)
		return 1;
	struct bpf_sock *sk = skops->sk;
	if (!sk)
		return 1;
	__u32 *mark = bpf_sk_storage_get(&xh_egress_inbound, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (mark)
		*mark = EGRESS_INBOUND_MARK;
	return 1;
}

SEC("cgroup/connect4")
int xh_egress_connect4(struct bpf_sock_addr *ctx)
{
	struct egress_deny_key key = {
		.cgroup_id = bpf_get_current_cgroup_id(),
		.family = AF_INET,
		.protocol = ctx->protocol,
		.user_port = ctx->user_port,
		.user_ip4 = ctx->user_ip4,
	};
	return egress_judge(&key);
}

SEC("cgroup/connect6")
int xh_egress_connect6(struct bpf_sock_addr *ctx)
{
	struct egress_deny_key key = {
		.cgroup_id = bpf_get_current_cgroup_id(),
		.family = AF_INET6,
		.protocol = ctx->protocol,
		.user_port = ctx->user_port,
	};
	/* Keep every context access at a compile-time offset: some supported
	 * verifiers reject pointer arithmetic derived from the modified sock_addr
	 * context, even when the loop is unrolled. */
	key.user_ip6[0] = ctx->user_ip6[0];
	key.user_ip6[1] = ctx->user_ip6[1];
	key.user_ip6[2] = ctx->user_ip6[2];
	key.user_ip6[3] = ctx->user_ip6[3];
	egress_normalize_mapped(&key);
	return egress_judge(&key);
}

/* sendmsg hooks cover unconnected UDP sendto/sendmsg destinations. */
SEC("cgroup/sendmsg4")
int xh_egress_sendmsg4(struct bpf_sock_addr *ctx)
{
	struct egress_deny_key key = {
		.cgroup_id = bpf_get_current_cgroup_id(),
		.family = AF_INET,
		.protocol = ctx->protocol,
		.user_port = ctx->user_port,
		.user_ip4 = ctx->user_ip4,
	};
	return egress_judge(&key);
}

SEC("cgroup/sendmsg6")
int xh_egress_sendmsg6(struct bpf_sock_addr *ctx)
{
	struct egress_deny_key key = {
		.cgroup_id = bpf_get_current_cgroup_id(),
		.family = AF_INET6,
		.protocol = ctx->protocol,
		.user_port = ctx->user_port,
	};
	key.user_ip6[0] = ctx->user_ip6[0];
	key.user_ip6[1] = ctx->user_ip6[1];
	key.user_ip6[2] = ctx->user_ip6[2];
	key.user_ip6[3] = ctx->user_ip6[3];
	egress_normalize_mapped(&key);
	return egress_judge(&key);
}


/* bind4/bind6: 1 = allow, 0 = EPERM. Walks the caller's cgroup ancestry like
 * the egress hooks, so a child cgroup or any descendant process is covered and
 * a parent cage cannot be bypassed from below.
 *   - TCP port 0 (an ephemeral listener) is refused: it is a listener outside
 *     the allowed set. UDP port 0 is allowed (client sockets bind it).
 *   - Protocols other than TCP/UDP (SCTP, raw, ...) are refused. */
static __always_inline int bind_decide(struct bpf_sock_addr *ctx, __u64 *owner)
{
	__u64 allow_owner = 0;
	__u32 protocol = ctx->protocol;
	__u32 port = bpf_ntohs((__u16)ctx->user_port);
	for (int level = 0; level < EGRESS_ANCESTOR_SCAN; level++) {
		__u64 cgroup_id = bpf_get_current_ancestor_cgroup_id(level);
		if (!cgroup_id) {
			*owner = allow_owner;
			return 1;
		}
		struct egress_policy_state *policy = bpf_map_lookup_elem(&xh_bind_policies, &cgroup_id);
		if (!policy)
			continue;
		struct egress_policy_state snapshot = *policy;
		*owner = cgroup_id;
		if (snapshot.state != EGRESS_POLICY_ACTIVE || !snapshot.generation || snapshot.pad)
			return 0;
		if (protocol != 6 && protocol != 17)
			return 0;
		if (port == 0) {
			if (protocol == 6)
				return 0;
		} else {
			struct egress_bind_key key = { .cgroup_id = cgroup_id, .protocol = protocol, .port = port };
			struct egress_allow_value *allow = bpf_map_lookup_elem(&xh_bind_ports, &key);
			if (!allow || allow->generation != snapshot.generation)
				return 0;
		}
		struct egress_policy_state *confirm = bpf_map_lookup_elem(&xh_bind_policies, &cgroup_id);
		if (!confirm || confirm->state != snapshot.state || confirm->generation != snapshot.generation || confirm->pad)
			return 0;
		if (!allow_owner)
			allow_owner = cgroup_id;
	}
	/* A hierarchy deeper than the bounded scan is not safe to allow. */
	if (bpf_get_current_ancestor_cgroup_id(EGRESS_ANCESTOR_SCAN)) {
		*owner = bpf_get_current_cgroup_id();
		return 0;
	}
	*owner = allow_owner;
	return 1;
}

/* A bind is counted under the policy's cgroup like an egress verdict, with
 * the port only (the bind address is not part of the policy). */
static __always_inline int bind_allowed(struct bpf_sock_addr *ctx)
{
	__u64 owner = 0;
	int ok = bind_decide(ctx, &owner);
	if (owner) {
		struct egress_stat_key sk = {
			.owner = owner,
			.family = ctx->family,
			.protocol = ctx->protocol,
			.port = bpf_ntohs((__u16)ctx->user_port),
			.kind = EGRESS_STAT_BIND,
		};
#ifndef XH_NO_STATS /* overhead A/B only (tests/vm/deny): never defined in a shipped build */
		stat_account(&sk, ok);
#endif
	}
	return ok;
}

SEC("cgroup/bind4")
int xh_egress_bind4(struct bpf_sock_addr *ctx)
{
	return bind_allowed(ctx);
}

SEC("cgroup/bind6")
int xh_egress_bind6(struct bpf_sock_addr *ctx)
{
	return bind_allowed(ctx);
}

/* Inbound PEER filtering. A cage with an ACTIVE row in xh_bind_policies may
 * accept a new TCP connection (a SYN without ACK arriving at one of its
 * sockets) only when xh_peer_rules holds a row for (local port, peer class) or
 * (local port, ANY) of the ACTIVE generation. A missing row drops the SYN
 * (fail closed) and is counted as EGRESS_STAT_PEER so the denial is attributed
 * and never learned. Only SYNs are judged: replies to the cage's own outbound
 * connections and packets of established connections are not inbound-initiated.
 * UDP and other protocols are NOT filtered. Classes mirror
 * pkg/baseline.PeerBucket: loopback, link_local, private (RFC1918, CGNAT,
 * ULA), public (everything else). */
#define PEER_ANY 0
#define PEER_LOOPBACK 1
#define PEER_LINK_LOCAL 2
#define PEER_PRIVATE 3
#define PEER_PUBLIC 4
#define PEER_UNKNOWN 5

struct egress_peer_key {
	__u64 cgroup_id;
	__u32 port;
	__u32 class;
};

_Static_assert(sizeof(struct egress_peer_key) == 16, "egress peer key ABI must be 16 bytes");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct egress_peer_key);
	__type(value, struct egress_allow_value);
} xh_peer_rules SEC(".maps");

static __always_inline __u32 peer_class4(const __u8 *a)
{
	if (a[0] == 127)
		return PEER_LOOPBACK;
	if (a[0] == 169 && a[1] == 254)
		return PEER_LINK_LOCAL;
	if (a[0] == 0)
		return PEER_UNKNOWN;
	if (a[0] == 10 || (a[0] == 172 && (a[1] & 0xf0) == 16) || (a[0] == 192 && a[1] == 168) ||
	    (a[0] == 100 && (a[1] & 0xc0) == 64))
		return PEER_PRIVATE;
	return PEER_PUBLIC;
}

static __always_inline __u32 peer_class6(const __u8 *a)
{
	int zero10 = 1;
#pragma unroll
	for (int i = 0; i < 10; i++)
		if (a[i])
			zero10 = 0;
	if (zero10 && a[10] == 0xff && a[11] == 0xff)
		return peer_class4(a + 12);
	int zero15 = 1;
#pragma unroll
	for (int i = 0; i < 15; i++)
		if (a[i])
			zero15 = 0;
	if (zero15 && a[15] == 1)
		return PEER_LOOPBACK;
	if (zero15 && a[15] == 0)
		return PEER_UNKNOWN;
	if (a[0] == 0xfe && (a[1] & 0xc0) == 0x80)
		return PEER_LINK_LOCAL;
	if ((a[0] & 0xfe) == 0xfc)
		return PEER_PRIVATE;
	return PEER_PUBLIC;
}

static __always_inline int peer_rule_ok(__u64 cgroup_id, __u32 port, __u32 class, __u64 gen)
{
	struct egress_peer_key k = { .cgroup_id = cgroup_id, .port = port, .class = PEER_ANY };
	struct egress_allow_value *v = bpf_map_lookup_elem(&xh_peer_rules, &k);
	if (v && v->generation == gen)
		return 1;
	k.class = class;
	v = bpf_map_lookup_elem(&xh_peer_rules, &k);
	return v && v->generation == gen;
}

/* 1 = accept, 0 = drop. *owner = the cgroup whose policy decided (0: none). */
static __always_inline int peer_decide(struct __sk_buff *skb, __u32 port, __u32 class, __u64 *owner)
{
	__u64 allow_owner = 0;
	for (int level = 0; level < EGRESS_ANCESTOR_SCAN; level++) {
		__u64 cgroup_id = bpf_skb_ancestor_cgroup_id(skb, level);
		if (!cgroup_id) {
			*owner = allow_owner;
			return 1;
		}
		struct egress_policy_state *policy = bpf_map_lookup_elem(&xh_bind_policies, &cgroup_id);
		if (!policy)
			continue;
		struct egress_policy_state snapshot = *policy;
		*owner = cgroup_id;
		if (snapshot.state != EGRESS_POLICY_ACTIVE || !snapshot.generation || snapshot.pad)
			return 0;
		if (!peer_rule_ok(cgroup_id, port, class, snapshot.generation))
			return 0;
		struct egress_policy_state *confirm = bpf_map_lookup_elem(&xh_bind_policies, &cgroup_id);
		if (!confirm || confirm->state != snapshot.state || confirm->generation != snapshot.generation || confirm->pad)
			return 0;
		if (!allow_owner)
			allow_owner = cgroup_id;
	}
	if (bpf_skb_ancestor_cgroup_id(skb, EGRESS_ANCESTOR_SCAN)) {
		*owner = bpf_skb_cgroup_id(skb);
		return 0;
	}
	*owner = allow_owner;
	return 1;
}

SEC("cgroup_skb/ingress")
int xh_peer_ingress(struct __sk_buff *skb)
{
#ifdef XH_TEST_NO_PEER /* failing-first proof only (tests/vm/enf): never defined in a shipped build */
	return 1;
#endif
	__u8 hdr[40] = {};
	__u8 tcp[16] = {};
	__u32 family, class, l4;
	__u8 peer[16] = {};
	if (bpf_skb_load_bytes_relative(skb, 0, hdr, 1, BPF_HDR_START_NET))
		goto fail;
	__u8 version = hdr[0] >> 4;
	if (version == 4) {
		if (bpf_skb_load_bytes_relative(skb, 0, hdr, 20, BPF_HDR_START_NET))
			goto fail;
		if (hdr[9] != 6)
			return 1;
		__u32 ihl = (__u32)(hdr[0] & 0x0f) * 4;
		if (ihl < 20 || ihl > 60)
			goto fail;
		family = AF_INET;
		__builtin_memcpy(peer, &hdr[12], 4);
		class = peer_class4(peer);
		l4 = ihl;
	} else if (version == 6) {
		if (bpf_skb_load_bytes_relative(skb, 0, hdr, 40, BPF_HDR_START_NET))
			goto fail;
		if (hdr[6] == 17 || hdr[6] == 58)
			return 1;
		if (hdr[6] != 6)
			goto fail; /* extension header chain: cannot locate TCP, fail closed */
		family = AF_INET6;
		__builtin_memcpy(peer, &hdr[8], 16);
		class = peer_class6(peer);
		l4 = 40;
	} else {
		goto fail;
	}
	if (bpf_skb_load_bytes_relative(skb, l4, tcp, 14, BPF_HDR_START_NET))
		goto fail;
	/* Only a new connection attempt (SYN, no ACK) is judged. */
	if (!(tcp[13] & 0x02) || (tcp[13] & 0x10))
		return 1;
	__u32 port = ((__u32)tcp[2] << 8) | tcp[3];
	__u64 owner = 0;
	int ok = peer_decide(skb, port, class, &owner);
	if (owner) {
		struct egress_stat_key sk = {
			.owner = owner,
			.family = family,
			.protocol = 6,
			.port = port,
			.kind = EGRESS_STAT_PEER,
		};
		if (family == AF_INET) {
			__builtin_memcpy(&sk.ip[0], peer, 4);
		} else {
			__builtin_memcpy(&sk.ip[0], peer, 16);
		}
#ifndef XH_NO_STATS
		stat_account(&sk, ok);
#endif
	}
	return ok;
fail:
	/* Unparseable packet: refuse it only inside a policed cage. */
	{
		__u64 owner = 0;
		return peer_decide(skb, 0, PEER_UNKNOWN, &owner) || !owner ? 1 : 0;
	}
}

char LICENSE[] SEC("license") = "GPL";
