// SPDX-License-Identifier: GPL-2.0
/* Exact-match, expiring egress denylist. Kept in its own ELF object so the
 * optional cgroup hooks do not change the main sensor object's load path. */
#include "headers/vmlinux.h"
#include <bpf/bpf_helpers.h>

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

_Static_assert(sizeof(struct egress_deny_key) == 48, "egress deny key ABI must be 48 bytes");
_Static_assert(sizeof(struct egress_deny_value) == 8, "egress deny value ABI must be 8 bytes");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 32768);
	__type(key, struct egress_deny_key);
	__type(value, struct egress_deny_value);
} xh_egress_denies SEC(".maps");

static __always_inline int egress_allowed(struct egress_deny_key *key)
{
	struct egress_deny_value *value = bpf_map_lookup_elem(&xh_egress_denies, key);
	if (!value) {
		return 1;
	}

	if (value->expires_at_ns <= bpf_ktime_get_ns()) {
		/* Leave deletion to userspace: deleting here can race with a refresh
		 * of this key and remove the refreshed entry. */
		return 1;
	}

	return 0;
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
	return egress_allowed(&key);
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
	return egress_allowed(&key);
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
	return egress_allowed(&key);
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
	return egress_allowed(&key);
}

char LICENSE[] SEC("license") = "GPL";
