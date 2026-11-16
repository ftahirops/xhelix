// SPDX-License-Identifier: GPL-2.0
// Metadata-only, explicitly armed task measurement for native release.
#include "headers/vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

struct probe_token { __u64 a, b; };
struct probe_target { struct probe_token token; __u64 after_ns, until_ns; };
struct probe_snapshot {
    __u32 pid, uid;
    __u64 cgroup_id, start_boot_ns, event_boot_ns;
};
_Static_assert(sizeof(struct probe_target) == 32, "target ABI");
_Static_assert(sizeof(struct probe_snapshot) == 32, "snapshot ABI");
struct {
    __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 128);
    __type(key, __u32); __type(value, struct probe_target);
} xh_probe_targets SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 1024);
    __type(key, struct probe_token); __type(value, struct probe_snapshot);
} xh_probe_results SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1);
    __type(key, __u32); __type(value, __u64);
} xh_probe_errors SEC(".maps");
static __always_inline void probe_error(void) {
    __u32 zero = 0;
    __u64 *count = bpf_map_lookup_elem(&xh_probe_errors, &zero);
    if (count) __sync_fetch_and_add(count, 1);
}
SEC("raw_tracepoint/sys_enter")
int xh_task_probe(struct bpf_raw_tracepoint_args *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    struct probe_target *target = bpf_map_lookup_elem(&xh_probe_targets, &pid);
    if (!target) return 0;
    struct probe_target copy = *target;
    __u64 now = bpf_ktime_get_boot_ns();
    if (now <= copy.after_ns || now >= copy.until_ns) return 0;
    if (bpf_map_lookup_elem(&xh_probe_results, &copy.token)) return 0;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    struct probe_snapshot result = {};
    result.pid = pid;
    result.uid = (__u32)bpf_get_current_uid_gid();
    result.cgroup_id = bpf_get_current_cgroup_id();
    result.start_boot_ns = BPF_CORE_READ(leader, start_boottime);
    result.event_boot_ns = now;
    if (!result.start_boot_ns || !result.cgroup_id) { probe_error(); return 0; }
    /* Never mutate an existing result. Hash insertion publishes a complete
       record; userspace cannot observe a mixed in-place snapshot update. */
    long rc = bpf_map_update_elem(&xh_probe_results, &copy.token, &result, BPF_NOEXIST);
    if (rc && rc != -17 /* EEXIST: another thread published this epoch */)
        probe_error();
    return 0;
}
char LICENSE[] SEC("license") = "GPL";
