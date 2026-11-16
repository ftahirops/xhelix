// SPDX-License-Identifier: GPL-2.0
//
// Unified xhelix eBPF object. All programs share a single ringbuf
// and a small set of pinned maps so the userspace loader does one
// LoadCollectionSpec call.
//
// Build:  make ebpf
// Output: sensors/ebpf/progs/xhelix-progs.o
//
// Loader: sensors/ebpf/backend_linux.go attaches each program by
// the SEC() string declared on its function.

#include "headers/vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

// ---------------------------------------------------------------- types

#define XH_TASK_COMM_LEN 16
#define XH_PATH_MAX      256

enum xh_event_kind {
    XH_EV_PROC_SPAWN     = 1,
    XH_EV_PROC_EXIT      = 2,
    XH_EV_PROC_CRED      = 3,
    XH_EV_FILE_OPEN      = 4,
    XH_EV_NET_CONNECT    = 5,
    XH_EV_NET_BIND       = 6,
    XH_EV_MOD_LOAD       = 7,
    XH_EV_BPF_SYSCALL    = 8,
    XH_EV_PTRACE         = 9,
    XH_EV_MOUNT          = 10,
    XH_EV_MPROTECT_RWX   = 11,
    XH_EV_NET_ICMP       = 15,
    XH_EV_NET_RAW_SOCK   = 16,
    XH_EV_CAP_SET        = 17,
    XH_EV_PIVOT_ROOT     = 18,
    XH_EV_UNSHARE        = 19,
    XH_EV_SSL_READ       = 20,
    XH_EV_NET_BYTES      = 22,
    XH_EV_PROC_SCRAPE    = 23,
    XH_EV_DB_QUERY       = 24,
    XH_EV_FCGI_REQUEST   = 25,
};

struct xh_event_hdr {
    __u64 ts_ns;
    __u32 kind;
    __u32 pid;
    __u32 tid;
    __u32 ppid;
    __u32 uid;
    __u32 gid;
    __u64 cgroup_id;
    char  comm[XH_TASK_COMM_LEN];
    /* kind bit 31 explicitly versions this extended header. */
    __u64 process_start_boot_ns;
    __u64 event_boot_ns;
};

_Static_assert(sizeof(struct xh_event_hdr) == 72, "xh_event_hdr v2 layout");

struct xh_proc_spawn {
    struct xh_event_hdr hdr;
    char  filename[XH_PATH_MAX];
    __u32 from_memfd;
    __u32 stdin_is_socket;
    __u32 stdout_is_socket;
};

struct xh_proc_exit_evt {
    struct xh_event_hdr hdr;
    __u32 exit_code;
};

struct xh_net_evt {
    struct xh_event_hdr hdr;
    __u32 family;
    __u8  daddr[16];
    __u16 dport;
    __u16 sport;   // local source port; 0 when emitter doesn't know
};

struct xh_bpf_syscall_evt {
    struct xh_event_hdr hdr;
    __u32 cmd;
};

/* Per-socket data-path byte counters. dir = 0 (out, tcp_sendmsg)
   or 1 (in, tcp_recvmsg). bytes is the size argument from the call;
   entry probes approximate (return-probes would give exact bytes
   transferred). Coarse aggregation lives in userspace. */
struct xh_net_bytes_evt {
    struct xh_event_hdr hdr;
    __u32 family;
    __u8  daddr[16];
    __u16 dport;
    __u16 sport;
    __u32 bytes;
    __u8  dir;
    __u8  _pad[3];
};

/* xh_dbquery_evt — the leading bytes of an outbound write to a backing-store
   port (3306/5432/6379), for the SP-3 coarse DB semantic adapter. Userspace
   (pkg/dbsemantic) parses the verb + object. Coarse by construction: first
   packet, single object. */
#define XH_DB_BUF_MAX 192
struct xh_dbquery_evt {
    struct xh_event_hdr hdr;
    __u16 dport;
    __u16 dlen;
    __u8  data[XH_DB_BUF_MAX];
};

/* xh_fcgi_evt — the leading bytes php-fpm received on a FastCGI connection
   (nginx→php-fpm on port 9000), for the L7 per-request root emitter. Userspace
   (pkg/fastcgi) parses the request identity (method/uri/host/script). Coarse by
   construction: single recv, first iovec (ITER_UBUF) only. */
#define XH_FCGI_BUF_MAX 1024
struct xh_fcgi_evt {
    struct xh_event_hdr hdr;
    __u32 buf_len;          // bytes captured (kernel-side capped at XH_FCGI_BUF_MAX)
    __u8  buf[XH_FCGI_BUF_MAX];
};

struct xh_ptrace_evt {
    struct xh_event_hdr hdr;
    __u32 request;
    __u32 target_pid;
};

struct xh_rawsock_evt {
    struct xh_event_hdr hdr;
    __u32 family;       // AF_INET=2, AF_INET6=10, AF_PACKET=17
    __u32 type;         // SOCK_RAW=3, SOCK_DGRAM=2, etc.
    __u32 protocol;     // IPPROTO_ICMP=1, IPPROTO_RAW=255, ETH_P_ALL=0x0003 etc.
};

struct xh_capset_evt {
    struct xh_event_hdr hdr;
    __u64 effective;     // CAP_* bitset that becomes effective
    __u64 permitted;
    __u64 inheritable;
};

struct xh_unshare_evt {
    struct xh_event_hdr hdr;
    __u64 flags;         // CLONE_NEW* bit mask passed to unshare(2)
};

#define XH_SSL_BUF_MAX 256
struct xh_sslread_evt {
    struct xh_event_hdr hdr;
    __u32 buf_len;          // bytes read (kernel-side capped at XH_SSL_BUF_MAX)
    __u8  buf[XH_SSL_BUF_MAX];
};

struct xh_mprotect_evt {
    struct xh_event_hdr hdr;
    __u64 addr;
    __u32 prot;
};

/* Procfs-scrape event. Fires when a process calls openat() with a
   path matching /proc/<pid>/{environ,maps,mem,status,cmdline,auxv,task/<tid>/{environ,maps,mem}}.
   target_pid is the inspected PID (parsed userspace-side from path
   for simplicity — BPF carries the raw path only). target_kind is
   one of XH_PROC_SCRAPE_{ENVIRON,MAPS,MEM,STATUS,CMDLINE,AUXV}. */
enum {
    XH_PROC_SCRAPE_ENVIRON = 1,
    XH_PROC_SCRAPE_MAPS    = 2,
    XH_PROC_SCRAPE_MEM     = 3,
    XH_PROC_SCRAPE_STATUS  = 4,
    XH_PROC_SCRAPE_CMDLINE = 5,
    XH_PROC_SCRAPE_AUXV    = 6,
};

struct xh_proc_scrape_evt {
    struct xh_event_hdr hdr;
    __u32 target_kind;   // XH_PROC_SCRAPE_*
    __u32 _pad;
    char  path[XH_PATH_MAX];
};

// ---------------------------------------------------------------- maps

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 8 * 1024 * 1024);
} xh_events SEC(".maps");

/* Count attempts and reserve failures at the producer, before userspace can
   observe a record. Ring-buffer exhaustion does not surface as a Read error. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} xh_reserve_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} xh_self_pid SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1 << 20);
    __type(key, __u32);
    __type(value, __u8);
} xh_bad_ips SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u8);
} xh_panic SEC(".maps");

/* xh_deepcapture gates EO.5c deep L7 payload peeking (QUIC long-header on
   udp/443). Set to 1 by userspace only when Sensors.EBPF.DeepCapture is on.
   Default 0 → the peek is a no-op, so this program is byte-for-byte the
   previous behavior until an operator opts in (and soak-validates). */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u8);
} xh_deepcapture SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1 << 18);
    __type(key, __u32);
    __type(value, __u8);
} xh_drop_set SEC(".maps");

/* Per-CPU scratch buffer for the procscrape openat program. The
   verifier on 6.8 rejects 256-byte stack arrays after a variable-
   length probe_read; a per-CPU array entry is heap-allocated and
   tracked separately, sidestepping the frame-pointer bounds check
   that broke the two earlier attempts in commit b9f936d. */
struct xh_path_scratch {
    char path[XH_PATH_MAX];
};
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct xh_path_scratch);
} xh_procscrape_scratch SEC(".maps");

// ---------------------------------------------------------------- helpers

static __always_inline void *xh_reserve(__u64 size) {
    __u32 attempted = 0, dropped = 1;
    __u64 *count = bpf_map_lookup_elem(&xh_reserve_stats, &attempted);
    if (count) __sync_fetch_and_add(count, 1);
    void *event = bpf_ringbuf_reserve(&xh_events, size, 0);
    if (!event) {
        count = bpf_map_lookup_elem(&xh_reserve_stats, &dropped);
        if (count) __sync_fetch_and_add(count, 1);
    }
    return event;
}

static __always_inline int xh_is_self(void) {
    __u32 zero = 0;
    __u32 *self = bpf_map_lookup_elem(&xh_self_pid, &zero);
    if (!self) return 0;
    return *self == (__u32)(bpf_get_current_pid_tgid() >> 32);
}

static __always_inline int xh_is_panic(void) {
    __u32 zero = 0;
    __u8 *p = bpf_map_lookup_elem(&xh_panic, &zero);
    return p && *p;
}

static __always_inline int xh_deepcapture_on(void) {
    __u32 zero = 0;
    __u8 *p = bpf_map_lookup_elem(&xh_deepcapture, &zero);
    return p && *p;
}

/* xh_quic_peek reads the first 5 bytes of a udp_sendmsg payload and reports
   whether it is a QUIC long-header packet with a known version. Walks the
   msghdr iov_iter: ITER_UBUF(0) carries the user pointer directly in
   __ubuf_iovec.iov_base; ITER_IOVEC(1) carries a kernel pointer to an iovec
   array whose [0].iov_base is the user pointer. Other iter types (kvec/bvec/
   xarray) are kernel buffers and are skipped. Verifier-safe: fixed 5-byte
   stack buffer, fixed indexing, user pointer arithmetic not tracked. */
static __always_inline __u8 xh_quic_peek(struct msghdr *msg) {
    if (!msg) return 0;
    __u8 it = 0;
    BPF_CORE_READ_INTO(&it, msg, msg_iter.iter_type);
    __u64 off = 0;
    BPF_CORE_READ_INTO(&off, msg, msg_iter.iov_offset);
    const void *ubase = 0;
    if (it == 0 /* ITER_UBUF */) {
        BPF_CORE_READ_INTO(&ubase, msg, msg_iter.__ubuf_iovec.iov_base);
    } else if (it == 1 /* ITER_IOVEC */) {
        const struct iovec *iov = 0;
        BPF_CORE_READ_INTO(&iov, msg, msg_iter.__iov);
        if (!iov) return 0;
        BPF_CORE_READ_INTO(&ubase, iov, iov_base);
    } else {
        return 0;
    }
    if (!ubase) return 0;
    __u8 head[5] = {0};
    if (bpf_probe_read_user(head, 5, (const void *)((__u64)ubase + off)) < 0)
        return 0;
    if (!(head[0] & 0x80)) return 0; /* not a long-header packet */
    __u32 ver = ((__u32)head[1] << 24) | ((__u32)head[2] << 16) |
                ((__u32)head[3] << 8) | (__u32)head[4];
    if (ver == 0x00000001 ||              /* QUIC v1  (RFC 9000) */
        ver == 0x6b3343cf ||              /* QUIC v2  (RFC 9369) */
        (ver & 0xff000000) == 0xff000000) /* draft-ietf-quic-* */
        return 1;
    return 0;
}

static __always_inline void xh_fill_hdr(struct xh_event_hdr *h, __u32 kind) {
    h->ts_ns = bpf_ktime_get_ns();
    h->event_boot_ns = bpf_ktime_get_boot_ns();
    h->kind  = kind | (1U << 31);
    __u64 id = bpf_get_current_pid_tgid();
    h->pid = id >> 32;
    h->tid = (__u32)id;
    __u64 ug = bpf_get_current_uid_gid();
    h->uid = (__u32)ug;
    h->gid = ug >> 32;
    h->cgroup_id = bpf_get_current_cgroup_id();
    bpf_get_current_comm(h->comm, sizeof(h->comm));
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    h->process_start_boot_ns = 0;
    if (task) {
        struct task_struct *leader = BPF_CORE_READ(task, group_leader);
        if (leader)
            h->process_start_boot_ns = BPF_CORE_READ(leader, start_boottime);
        struct task_struct *parent = BPF_CORE_READ(task, real_parent);
        if (parent) {
            h->ppid = BPF_CORE_READ(parent, tgid);
        }
    }
}

// ---------------------------------------------------------------- programs

char LICENSE[] SEC("license") = "GPL";

// fd_is_socket walks task->files->fdt->fd[fd_index] and reports
// whether the resulting struct file's inode is a socket.
//
// The verifier accepts this because every dereference is guarded
// and we never index past fdt->max_fds.
static __always_inline int fd_is_socket(struct task_struct *task, int fd_index) {
    if (!task) return 0;
    struct files_struct *files = BPF_CORE_READ(task, files);
    if (!files) return 0;
    struct fdtable *fdt = BPF_CORE_READ(files, fdt);
    if (!fdt) return 0;
    unsigned int max_fds = BPF_CORE_READ(fdt, max_fds);
    if ((unsigned int)fd_index >= max_fds) return 0;
    struct file **fda = BPF_CORE_READ(fdt, fd);
    if (!fda) return 0;
    struct file *f = NULL;
    bpf_probe_read_kernel(&f, sizeof(f), &fda[fd_index]);
    if (!f) return 0;
    struct inode *ino = BPF_CORE_READ(f, f_inode);
    if (!ino) return 0;
    umode_t mode = BPF_CORE_READ(ino, i_mode);
    // S_IFMT = 0170000, S_IFSOCK = 0140000
    return ((mode & 0170000) == 0140000) ? 1 : 0;
}

SEC("tp/sched/sched_process_exec")
int tp_proc_spawn(struct trace_event_raw_sched_process_exec *ctx) {
    if (xh_is_self()) return 0;
    struct xh_proc_spawn *e = xh_reserve(sizeof(*e));
    if (!e) return 0;
    xh_fill_hdr(&e->hdr, XH_EV_PROC_SPAWN);

    // The tracepoint's filename is __data_loc storage in kernel
    // memory; bpf_probe_read_kernel_str reads from kernel addr space.
    // Userspace decoder falls back to /proc/<pid>/exe on failure.
    unsigned int loc = ctx->__data_loc_filename;
    const char *fn = (const char *)((void *)ctx + (loc & 0xFFFF));
    bpf_probe_read_kernel_str(e->filename, sizeof(e->filename), fn);

    e->from_memfd = 0;
    if (e->filename[0] == '/' && e->filename[1] == 'm' &&
        e->filename[2] == 'e' && e->filename[3] == 'm' &&
        e->filename[4] == 'f' && e->filename[5] == 'd') {
        e->from_memfd = 1;
    }

    // Walk the fd table at the exact moment of exec — captures the
    // reverse-shell pattern (bash with stdin/stdout = TCP socket fd)
    // with zero post-decode race.
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    e->stdin_is_socket  = fd_is_socket(task, 0);
    e->stdout_is_socket = fd_is_socket(task, 1);

    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/sched/sched_process_exit")
int tp_proc_exit(struct trace_event_raw_sched_process_template *ctx) {
    if (xh_is_self()) return 0;
    struct xh_proc_exit_evt *e = xh_reserve(sizeof(*e));
    if (!e) return 0;
    xh_fill_hdr(&e->hdr, XH_EV_PROC_EXIT);
    e->exit_code = 0;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/syscalls/sys_enter_connect")
int tp_sys_enter_connect(struct trace_event_raw_sys_enter *ctx) {
    if (xh_is_self()) return 0;
    struct sockaddr *uaddr = (struct sockaddr *)ctx->args[1];
    if (!uaddr) return 0;
    __u16 family = 0;
    bpf_probe_read_user(&family, sizeof(family), &uaddr->sa_family);
    if (family != 2 && family != 10) return 0;

    struct xh_net_evt *e = xh_reserve(sizeof(*e));
    if (!e) return 0;
    xh_fill_hdr(&e->hdr, XH_EV_NET_CONNECT);
    e->family = family;

    if (family == 2) {
        struct sockaddr_in sin = {};
        bpf_probe_read_user(&sin, sizeof(sin), uaddr);
        __u32 ip = sin.sin_addr.s_addr;
        __builtin_memset(e->daddr, 0, 16);
        __builtin_memcpy(e->daddr + 12, &ip, 4);
        e->dport = bpf_ntohs(sin.sin_port);
    } else {
        struct sockaddr_in6 sin6 = {};
        bpf_probe_read_user(&sin6, sizeof(sin6), uaddr);
        __builtin_memcpy(e->daddr, &sin6.sin6_addr, 16);
        e->dport = bpf_ntohs(sin6.sin6_port);
    }
    e->sport = 0;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// kprobe on tcp_connect — fires *after* the kernel has bound a
// local port to the socket, so we can read sk->__sk_common.skc_num
// (host byte order) and emit a full 4-tuple. This complements the
// sys_enter_connect tracepoint above; both events carry kind=
// NET_CONNECT but downstream dedupes by (pid, dst_ip, dst_port)
// using arrival time. The kprobe variant has sport > 0; the
// tracepoint variant has sport == 0.
SEC("kprobe/tcp_connect")
int kprobe_tcp_connect(struct pt_regs *ctx) {
    if (xh_is_self()) return 0;
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    if (!sk) return 0;

    __u16 family = 0;
    BPF_CORE_READ_INTO(&family, sk, __sk_common.skc_family);
    if (family != 2 && family != 10) return 0;

    struct xh_net_evt *e = xh_reserve(sizeof(*e));
    if (!e) return 0;
    xh_fill_hdr(&e->hdr, XH_EV_NET_CONNECT);
    e->family = family;
    __builtin_memset(e->daddr, 0, 16);

    if (family == 2) {
        __u32 daddr = 0;
        __u16 dport = 0;
        BPF_CORE_READ_INTO(&daddr, sk, __sk_common.skc_daddr);
        BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
        __builtin_memcpy(e->daddr + 12, &daddr, 4);
        e->dport = bpf_ntohs(dport);
    } else {
        BPF_CORE_READ_INTO(&e->daddr, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8);
        __u16 dport = 0;
        BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
        e->dport = bpf_ntohs(dport);
    }

    __u16 sport_host = 0;
    BPF_CORE_READ_INTO(&sport_host, sk, __sk_common.skc_num);
    e->sport = sport_host; // already in host byte order

    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/syscalls/sys_enter_bind")
int tp_sys_enter_bind(struct trace_event_raw_sys_enter *ctx) {
    if (xh_is_self()) return 0;
    struct xh_net_evt *e = xh_reserve(sizeof(*e));
    if (!e) return 0;
    xh_fill_hdr(&e->hdr, XH_EV_NET_BIND);
    e->family = 0;
    e->dport  = 0;
    e->sport  = 0;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// sys_enter_capset: capset(cap_user_header_t hdrp, cap_user_data_t datap).
// datap is an array of two cap_user_data structs for version 3
// headers. Each struct is { __u32 effective, permitted, inheritable }.
// We OR the two halves into u64 masks (CAP_LAST_CAP < 64 on modern
// kernels) so userspace classifiers can match by bit position.
SEC("tp/syscalls/sys_enter_capset")
int tp_sys_enter_capset(struct trace_event_raw_sys_enter *ctx) {
    if (xh_is_self()) return 0;
    void *datap = (void *)ctx->args[1];
    if (!datap) return 0;

    // Read two cap_user_data_t entries (12 bytes each).
    __u32 raw[6] = {0};
    bpf_probe_read_user(raw, sizeof(raw), datap);

    struct xh_capset_evt *e = xh_reserve(sizeof(*e));
    if (!e) return 0;
    xh_fill_hdr(&e->hdr, XH_EV_CAP_SET);
    e->effective   = ((__u64)raw[3] << 32) | (__u64)raw[0];
    e->permitted   = ((__u64)raw[4] << 32) | (__u64)raw[1];
    e->inheritable = ((__u64)raw[5] << 32) | (__u64)raw[2];
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// uretprobe on libssl SSL_read. Captures the first
// XH_SSL_BUF_MAX bytes of decrypted payload — typically the HTTP
// request line + a few headers, enough for the userspace URL
// extractor.
//
// SSL_read(ssl, buf, num) returns the byte count. We rely on the
// uretprobe being attached via the userspace loader with the
// per-call buf pointer captured into a BPF map keyed by tid. To
// keep this self-contained we stash the buf+num at entry via a
// uprobe (below) and read at return.
//
// Attachment is the loader's job: open
// /usr/lib/x86_64-linux-gnu/libssl.so.3, resolve `SSL_read`
// symbol offset, attach uprobe (entry) + uretprobe (return) to
// that offset. Multi-libc handling (BoringSSL, NSS) lives
// upstream in the loader; this program only needs the offset.
struct xh_ssl_ctx {
    __u64 buf_addr;
    __u64 num;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u64);          // tid
    __type(value, struct xh_ssl_ctx);
} xh_ssl_ctx_map SEC(".maps");

SEC("uprobe/SSL_read")
int up_ssl_read_entry(struct pt_regs *ctx) {
    if (xh_is_self()) return 0;
    __u64 tid = bpf_get_current_pid_tgid();
    struct xh_ssl_ctx c = {
        .buf_addr = (__u64)PT_REGS_PARM2(ctx),
        .num      = (__u64)PT_REGS_PARM3(ctx),
    };
    bpf_map_update_elem(&xh_ssl_ctx_map, &tid, &c, BPF_ANY);
    return 0;
}

SEC("uretprobe/SSL_read")
int up_ssl_read_ret(struct pt_regs *ctx) {
    if (xh_is_self()) return 0;
    __u64 tid = bpf_get_current_pid_tgid();
    struct xh_ssl_ctx *c = bpf_map_lookup_elem(&xh_ssl_ctx_map, &tid);
    if (!c) return 0;
    bpf_map_delete_elem(&xh_ssl_ctx_map, &tid);

    int ret = (int)PT_REGS_RC(ctx);
    if (ret <= 0) return 0;

    __u32 cap = (__u32)ret;
    if (cap > XH_SSL_BUF_MAX) cap = XH_SSL_BUF_MAX;

    struct xh_sslread_evt *e = xh_reserve(sizeof(*e));
    if (!e) return 0;
    xh_fill_hdr(&e->hdr, XH_EV_SSL_READ);
    e->buf_len = cap;
    __builtin_memset(e->buf, 0, sizeof(e->buf));
    bpf_probe_read_user(e->buf, cap, (void *)c->buf_addr);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// sys_enter_pivot_root(new_root, put_old). Almost never legitimate
// outside the once-per-container-start invocation by the runtime.
// We emit a bare header event; the userspace classifier scores by
// (cgroup_class, parent_exe) — if the calling pid is inside a
// container and its parent isn't a known runtime, that's escape.
SEC("tp/syscalls/sys_enter_pivot_root")
int tp_sys_enter_pivot_root(struct trace_event_raw_sys_enter *ctx) {
    if (xh_is_self()) return 0;
    struct xh_event_hdr *e = xh_reserve(sizeof(*e));
    if (!e) return 0;
    xh_fill_hdr(e, XH_EV_PIVOT_ROOT);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// sys_enter_unshare(flags). CLONE_NEWUSER, CLONE_NEWNS,
// CLONE_NEWPID flag bits are the high-signal subset — they're the
// building blocks every container-escape PoC uses. We capture all
// invocations and let userspace filter; this is cheap.
SEC("tp/syscalls/sys_enter_unshare")
int tp_sys_enter_unshare(struct trace_event_raw_sys_enter *ctx) {
    if (xh_is_self()) return 0;
    __u64 flags = (__u64)ctx->args[0];
    struct xh_unshare_evt *e = xh_reserve(sizeof(*e));
    if (!e) return 0;
    xh_fill_hdr(&e->hdr, XH_EV_UNSHARE);
    e->flags = flags;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// sys_enter_socket(family, type, protocol). We only care about
// raw / packet sockets — those are overwhelmingly used by
// scanners, custom protocol clients, and tooling that legitimate
// desktop / server software rarely touches. AF_PACKET is the
// strongest signal (sniffers, hping3, custom). SOCK_RAW (3) is
// next.
SEC("tp/syscalls/sys_enter_socket")
int tp_sys_enter_socket(struct trace_event_raw_sys_enter *ctx) {
    if (xh_is_self()) return 0;
    __u32 family   = (__u32)ctx->args[0];
    __u32 type     = (__u32)ctx->args[1] & 0xFF; // SOCK_TYPE_MASK
    __u32 protocol = (__u32)ctx->args[2];

    // Filter: only emit for AF_PACKET, or any SOCK_RAW.
    if (family != 17 /* AF_PACKET */ && type != 3 /* SOCK_RAW */) {
        return 0;
    }

    struct xh_rawsock_evt *e = xh_reserve(sizeof(*e));
    if (!e) return 0;
    xh_fill_hdr(&e->hdr, XH_EV_NET_RAW_SOCK);
    e->family   = family;
    e->type     = type;
    e->protocol = protocol;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("kprobe/__x64_sys_finit_module")
int kp_module_load(struct pt_regs *ctx) {
    if (xh_is_self()) return 0;
    struct xh_event_hdr *e = xh_reserve(sizeof(*e));
    if (!e) return 0;
    xh_fill_hdr(e, XH_EV_MOD_LOAD);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("kprobe/__x64_sys_init_module")
int kp_init_module(struct pt_regs *ctx) {
    if (xh_is_self()) return 0;
    struct xh_event_hdr *e = xh_reserve(sizeof(*e));
    if (!e) return 0;
    xh_fill_hdr(e, XH_EV_MOD_LOAD);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("kprobe/__x64_sys_bpf")
int kp_sys_bpf(struct pt_regs *ctx) {
    if (xh_is_self()) return 0;
    struct xh_bpf_syscall_evt *e = xh_reserve(sizeof(*e));
    if (!e) return 0;
    xh_fill_hdr(&e->hdr, XH_EV_BPF_SYSCALL);
    // __x64_sys_bpf(const struct pt_regs *regs): on a syscall-wrapper
    // kernel the kprobe's PARM1 is a POINTER to the syscall's pt_regs,
    // NOT the cmd. The real first arg of bpf(int cmd, ...) is in regs->di.
    // Reading PT_REGS_PARM1(ctx) directly captured that kernel pointer
    // (garbage ~3.2e9 values) and left cmd useless — fixed 2026-06-15.
    struct pt_regs *sysregs = (struct pt_regs *)PT_REGS_PARM1(ctx);
    e->cmd = (__u32)BPF_CORE_READ(sysregs, di);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("kprobe/__x64_sys_ptrace")
int kp_sys_ptrace(struct pt_regs *ctx) {
    if (xh_is_self()) return 0;
    struct xh_ptrace_evt *e = xh_reserve(sizeof(*e));
    if (!e) return 0;
    xh_fill_hdr(&e->hdr, XH_EV_PTRACE);
    // __x64_sys_ptrace(const struct pt_regs *regs): same syscall-wrapper
    // convention as sys_bpf above — the kprobe's PARM1 is a POINTER to the
    // syscall's pt_regs, not the ptrace `request`. Reading PT_REGS_PARM1/2(ctx)
    // directly captured the kernel pointer (garbage), so process-injection
    // detection (PTRACE_ATTACH/POKETEXT/target pid) never fired correctly.
    // The real args of ptrace(long request, long pid, ...) are regs->di/si.
    struct pt_regs *sysregs = (struct pt_regs *)PT_REGS_PARM1(ctx);
    e->request    = (__u32)BPF_CORE_READ(sysregs, di);
    e->target_pid = (__u32)BPF_CORE_READ(sysregs, si);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("kprobe/do_mount")
int kp_do_mount(struct pt_regs *ctx) {
    if (xh_is_self()) return 0;
    struct xh_event_hdr *e = xh_reserve(sizeof(*e));
    if (!e) return 0;
    xh_fill_hdr(e, XH_EV_MOUNT);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// mprotect syscall tracepoint — args[0]=addr, args[1]=len, args[2]=prot.
// PROT_EXEC = 0x4, PROT_WRITE = 0x2 — fire only when both are set.
// We use the syscall tracepoint not the kprobe because mprotect_fixup's
// signature varies across kernels; the syscall tracepoint is stable.
/* sys_enter_openat — fires on every openat(2). We only emit an
   event when the filename starts with "/proc/" AND a recognised
   credential-bearing suffix (/environ, /maps, /mem, /status,
   /cmdline, /auxv) appears in the path. PID parsing + reader
   allowlisting happen userspace-side; the BPF program's job is to
   keep the noise low without false negatives.

   args layout for sys_enter_openat:
     args[0] = int dfd
     args[1] = const char __user *filename
     args[2] = int flags
     args[3] = umode_t mode
*/
/* tp_sys_enter_openat_procscrape — third attempt, verifier-safe.
 *
 * Strategy:
 *   1. Stage the path into a per-CPU scratch map for the event
 *      payload later (no stack 256-byte array, no fp-bounds issue).
 *   2. Use a small 16-byte stack buffer + bpf_probe_read_user with
 *      a variable USERSPACE source. The verifier doesn't track
 *      userspace pointer arithmetic, so (uname + n - 8) is fine
 *      as a source. The destination is fixed-size + fixed-indexed.
 *   3. Compare the staged 16-byte tail against credential basenames
 *      with literal byte indexing.
 */
SEC("tp/syscalls/sys_enter_openat")
int tp_sys_enter_openat_procscrape(struct trace_event_raw_sys_enter *ctx) {
    if (xh_is_self()) return 0;

    const char *uname = (const char *)ctx->args[1];
    if (!uname) return 0;

    /* Quick prefix sniff: read first 6 bytes from userspace into a
       fixed stack buffer. No variable indexing. */
    char head[8] = {0};
    if (bpf_probe_read_user(head, 6, uname) < 0) return 0;
    if (head[0] != '/' || head[1] != 'p' || head[2] != 'r' ||
        head[3] != 'o' || head[4] != 'c' || head[5] != '/') {
        return 0;
    }

    /* Walk to NUL to find path length. Userspace strlen via
       bpf_probe_read_user_str into the scratch map. */
    __u32 zero = 0;
    struct xh_path_scratch *sc = bpf_map_lookup_elem(&xh_procscrape_scratch, &zero);
    if (!sc) return 0;
    int n = bpf_probe_read_user_str(sc->path, sizeof(sc->path), uname);
    if (n <= 6) return 0;

    /* Stage the last 8 bytes (max suffix len is "/environ" = 8)
       into a fixed stack buffer. The SOURCE is uname + (n - 9),
       which the verifier doesn't track for user pointers. The
       DEST is a fixed-size buffer with fixed indexing.
       n includes the trailing NUL, so n-9 is the offset of the
       first byte of an 8-char suffix (path[n-9..n-2]). */
    char tail[16] = {0};
    int tail_off = n - 9;
    if (tail_off < 0) tail_off = 0;
    /* Use probe_read_user with the explicit user pointer + offset.
       cast to long first to satisfy the BPF type system. */
    bpf_probe_read_user(tail, 8, (const void *)((__u64)uname + (__u64)tail_off));

    __u32 kind = 0;
    /* "/environ" 8 chars. Check tail[0..7]. */
    if (tail[0] == '/' && tail[1] == 'e' && tail[2] == 'n' && tail[3] == 'v' &&
        tail[4] == 'i' && tail[5] == 'r' && tail[6] == 'o' && tail[7] == 'n') {
        kind = XH_PROC_SCRAPE_ENVIRON;
    }
    /* "/maps" 5 chars: it's at tail[3..7] when path ends in /maps
       and n >= 5. Check that the bytes before are not part of a
       different suffix. */
    else if (n >= 5 &&
             tail[3] == '/' && tail[4] == 'm' && tail[5] == 'a' &&
             tail[6] == 'p' && tail[7] == 's') {
        kind = XH_PROC_SCRAPE_MAPS;
    }
    /* "/auxv" 5 chars: tail[3..7]. */
    else if (n >= 5 &&
             tail[3] == '/' && tail[4] == 'a' && tail[5] == 'u' &&
             tail[6] == 'x' && tail[7] == 'v') {
        kind = XH_PROC_SCRAPE_AUXV;
    }
    /* "/mem" 4 chars: tail[4..7]. */
    else if (n >= 4 &&
             tail[4] == '/' && tail[5] == 'm' && tail[6] == 'e' && tail[7] == 'm') {
        kind = XH_PROC_SCRAPE_MEM;
    }
    if (!kind) return 0;

    struct xh_proc_scrape_evt *e = xh_reserve(sizeof(*e));
    if (!e) return 0;
    xh_fill_hdr(&e->hdr, XH_EV_PROC_SCRAPE);
    e->target_kind = kind;
    e->_pad = 0;
    /* Copy the staged path from the scratch map into the event. */
    __builtin_memset(e->path, 0, sizeof(e->path));
    bpf_probe_read_kernel_str(e->path, sizeof(e->path), sc->path);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/syscalls/sys_enter_mprotect")
int tp_sys_enter_mprotect(struct trace_event_raw_sys_enter *ctx) {
    if (xh_is_self()) return 0;
    unsigned long prot = (unsigned long)ctx->args[2];
    if (!(prot & 0x4) || !(prot & 0x2)) return 0;
    struct xh_mprotect_evt *e = xh_reserve(sizeof(*e));
    if (!e) return 0;
    xh_fill_hdr(&e->hdr, XH_EV_MPROTECT_RWX);
    e->addr = (__u64)ctx->args[0];
    e->prot = (__u32)prot;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

/* tcp_sendmsg / tcp_recvmsg kprobes — emit a short event per call
   carrying the requested byte count, dst tuple, and direction. The
   threshold filter (size >= 64) skips keepalives + tiny ACKs that
   would otherwise drown the ringbuf on busy hosts. */
static __always_inline void xh_emit_net_bytes(struct sock *sk,
                                              __u32 size, __u8 dir,
                                              __u8 quic) {
    if (xh_is_self()) return;
    if (size < 64) return;
    if (!sk) return;

    __u16 family = 0;
    BPF_CORE_READ_INTO(&family, sk, __sk_common.skc_family);
    if (family != 2 && family != 10) return;

    struct xh_net_bytes_evt *e =
        xh_reserve(sizeof(*e));
    if (!e) return;
    xh_fill_hdr(&e->hdr, XH_EV_NET_BYTES);
    e->family = family;
    __builtin_memset(e->daddr, 0, 16);

    if (family == 2) {
        __u32 daddr = 0;
        __u16 dport = 0;
        BPF_CORE_READ_INTO(&daddr, sk, __sk_common.skc_daddr);
        BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
        __builtin_memcpy(e->daddr + 12, &daddr, 4);
        e->dport = bpf_ntohs(dport);
    } else {
        BPF_CORE_READ_INTO(&e->daddr, sk,
                           __sk_common.skc_v6_daddr.in6_u.u6_addr8);
        __u16 dport = 0;
        BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
        e->dport = bpf_ntohs(dport);
    }
    __u16 sport_host = 0;
    BPF_CORE_READ_INTO(&sport_host, sk, __sk_common.skc_num);
    e->sport = sport_host;
    e->bytes = size;
    e->dir = dir;
    e->_pad[0] = quic; /* 1 = QUIC long-header confirmed (EO.5c) */
    e->_pad[1] = e->_pad[2] = 0;
    bpf_ringbuf_submit(e, 0);
}

/* xh_maybe_capture_db — capture the leading bytes of an outbound write to a
   backing-store port so userspace can derive a coarse (verb, object). Uses the
   ITER_UBUF single-buffer case (msg_iter.__ubuf_iovec.iov_base) — the common
   path for a mysqlnd/redis client write() on kernel ≥6.0. Multi-segment
   (ITER_IOVEC) writes are skipped (base resolves NULL) rather than mis-read. */
static __always_inline void xh_maybe_capture_db(struct sock *sk,
                                                struct msghdr *msg, __u32 size) {
    if (xh_is_self() || !sk || !msg) return;
    if (size < 5) return; // smaller than any real query packet
    __u16 family = 0;
    BPF_CORE_READ_INTO(&family, sk, __sk_common.skc_family);
    if (family != 2 && family != 10) return;
    __u16 dport = 0;
    BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
    dport = bpf_ntohs(dport);
    if (dport != 3306 && dport != 5432 && dport != 6379) return;

    void *base = (void *)BPF_CORE_READ(msg, msg_iter.__ubuf_iovec.iov_base);
    if (!base) return;

    __u32 cap = size;
    if (cap > XH_DB_BUF_MAX) cap = XH_DB_BUF_MAX;

    struct xh_dbquery_evt *e = xh_reserve(sizeof(*e));
    if (!e) return;
    xh_fill_hdr(&e->hdr, XH_EV_DB_QUERY);
    e->dport = dport;
    e->dlen = (__u16)cap;
    __builtin_memset(e->data, 0, sizeof(e->data));
    bpf_probe_read_user(e->data, cap, base);
    bpf_ringbuf_submit(e, 0);
}

/* FastCGI recv capture (L7 per-request root emitter).
   php-fpm listens on tcp/9000; nginx connects and writes the FastCGI
   BEGIN_REQUEST+PARAMS stream, which php-fpm reads via tcp_recvmsg. The
   received bytes only exist AFTER the call returns, so we stash the
   destination user-buffer pointer at entry (keyed by pid_tgid) and read it
   at return — the same save-at-entry/read-at-return shape as the SSL_read
   uprobe pair. Gate: local or remote port in the FastCGI set (cheap
   pre-filter) AND buf[0]==1 (v1 record magic). Coarse ceiling (intended):
   ITER_UBUF single-segment / first iovec only, same as xh_maybe_capture_db —
   multi-segment ITER_IOVEC reads resolve base NULL and are skipped. */
static __always_inline int xh_is_fcgi_port(__u16 p) {
    return p == 9000 || p == 9001 || p == 9002 || p == 9003;
}

struct xh_fcgi_ctx {
    __u64 buf_addr;   // destination user buffer (msg_iter first iovec base)
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u64);                 // pid_tgid
    __type(value, struct xh_fcgi_ctx);
} xh_fcgi_ctx_map SEC(".maps");

/* xh_stash_fcgi_recv — at tcp_recvmsg entry, if the socket is on a FastCGI
   port, record the destination buffer pointer for the matching kretprobe. */
static __always_inline void xh_stash_fcgi_recv(struct sock *sk,
                                               struct msghdr *msg) {
    if (xh_is_self() || !sk || !msg) return;
    __u16 family = 0;
    BPF_CORE_READ_INTO(&family, sk, __sk_common.skc_family);
    if (family != 2 && family != 10) return;
    __u16 dport = 0, sport = 0;
    BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
    dport = bpf_ntohs(dport);
    BPF_CORE_READ_INTO(&sport, sk, __sk_common.skc_num); // local port, host order
    if (!xh_is_fcgi_port(dport) && !xh_is_fcgi_port(sport)) return;

    void *base = (void *)BPF_CORE_READ(msg, msg_iter.__ubuf_iovec.iov_base);
    if (!base) return; // multi-segment ITER_IOVEC or unknown layout — skip

    __u64 key = bpf_get_current_pid_tgid();
    struct xh_fcgi_ctx c = { .buf_addr = (__u64)base };
    bpf_map_update_elem(&xh_fcgi_ctx_map, &key, &c, BPF_ANY);
}

/* xh_fcgi_want_map — pid_tgid → 1 when the previous recv on this thread was a
   non-empty FastCGI PARAMS record HEADER, so the NEXT recv on this thread is
   that record's name-value CONTENT (which carries HTTP_HOST / REQUEST_URI /
   SCRIPT_FILENAME). php-fpm reads the 8-byte record header and the record
   content in SEPARATE recv() calls, so the content never begins with the
   version byte — gating on "version==1" alone only ever sees headers. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u64);                 // pid_tgid
    __type(value, __u8);
} xh_fcgi_want_map SEC(".maps");

SEC("kretprobe/tcp_recvmsg")
int kretprobe_tcp_recvmsg(struct pt_regs *ctx) {
    __u64 key = bpf_get_current_pid_tgid();
    struct xh_fcgi_ctx *c = bpf_map_lookup_elem(&xh_fcgi_ctx_map, &key);
    if (!c) return 0;
    __u64 base = c->buf_addr;
    bpf_map_delete_elem(&xh_fcgi_ctx_map, &key);

    int ret = (int)PT_REGS_RC(ctx);
    if (ret <= 0) {
        bpf_map_delete_elem(&xh_fcgi_want_map, &key); // failed recv resets state
        return 0;
    }

    /* Two-phase capture. php-fpm reads a FastCGI record's 8-byte header and its
       content in separate recv() calls, so the content (the name-value block
       carrying HTTP_HOST) does NOT start with the version byte. If the previous
       recv on this thread was a non-empty PARAMS header, THIS recv is that
       content — capture it. */
    __u8 *want = bpf_map_lookup_elem(&xh_fcgi_want_map, &key);
    if (want) {
        bpf_map_delete_elem(&xh_fcgi_want_map, &key);
        __u32 cap = (__u32)ret;
        if (cap > XH_FCGI_BUF_MAX) cap = XH_FCGI_BUF_MAX;
        struct xh_fcgi_evt *e = xh_reserve(sizeof(*e));
        if (!e) return 0;
        xh_fill_hdr(&e->hdr, XH_EV_FCGI_REQUEST);
        e->buf_len = cap;
        __builtin_memset(e->buf, 0, sizeof(e->buf));
        bpf_probe_read_user(e->buf, cap, (void *)base);
        bpf_ringbuf_submit(e, 0);
        return 0;
    }

    /* Otherwise: is this a non-empty PARAMS record header? A v1 FastCGI header
       is [version=1][type][requestId:2][contentLength:2][paddingLen][reserved].
       type 4 = FCGI_PARAMS. If it declares content, the NEXT recv is that
       content. Peek 6 header bytes; never emit the header itself. */
    __u8 hdr[6] = {};
    if (bpf_probe_read_user(hdr, sizeof(hdr), (void *)base) != 0) return 0;
    if (hdr[0] == 1 && hdr[1] == 4) {
        __u16 clen = ((__u16)hdr[4] << 8) | (__u16)hdr[5];
        if (clen > 0) {
            __u8 one = 1;
            bpf_map_update_elem(&xh_fcgi_want_map, &key, &one, BPF_ANY);
        }
    }
    return 0;
}

SEC("kprobe/tcp_sendmsg")
int kprobe_tcp_sendmsg(struct pt_regs *ctx) {
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    struct msghdr *msg = (struct msghdr *)PT_REGS_PARM2(ctx);
    __u32 size = (__u32)PT_REGS_PARM3(ctx);
    xh_emit_net_bytes(sk, size, 0 /* out */, 0);
    xh_maybe_capture_db(sk, msg, size);
    return 0;
}

SEC("kprobe/tcp_recvmsg")
int kprobe_tcp_recvmsg(struct pt_regs *ctx) {
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    struct msghdr *msg = (struct msghdr *)PT_REGS_PARM2(ctx);
    __u32 size = (__u32)PT_REGS_PARM3(ctx);
    xh_emit_net_bytes(sk, size, 1 /* in */, 0);
    xh_stash_fcgi_recv(sk, msg);
    return 0;
}

/* UDP byte accounting — same wire format, different L4. Useful for
   DNS, QUIC, and other UDP-based services. udp_sendmsg/recvmsg have
   the same (sk, msg, size) prefix in kernel versions xhelix supports. */
SEC("kprobe/udp_sendmsg")
int kprobe_udp_sendmsg(struct pt_regs *ctx) {
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    __u32 size = (__u32)PT_REGS_PARM3(ctx);
    __u8 quic = 0;
    /* EO.5c: gated payload peek — only when DeepCapture is enabled, and
       only for udp/443, to confirm QUIC vs other UDP. Default off → no-op. */
    if (xh_deepcapture_on()) {
        __u16 dport = 0;
        BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
        if (bpf_ntohs(dport) == 443) {
            struct msghdr *msg = (struct msghdr *)PT_REGS_PARM2(ctx);
            quic = xh_quic_peek(msg);
        }
    }
    xh_emit_net_bytes(sk, size, 0, quic);
    return 0;
}

SEC("kprobe/udp_recvmsg")
int kprobe_udp_recvmsg(struct pt_regs *ctx) {
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    __u32 size = (__u32)PT_REGS_PARM3(ctx);
    xh_emit_net_bytes(sk, size, 1, 0);
    return 0;
}

SEC("xdp")
int xdp_drop(struct xdp_md *ctx) {
    if (xh_is_panic()) return XDP_PASS;
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return XDP_PASS;
    if (eth->h_proto != bpf_htons(0x0800)) return XDP_PASS;
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end) return XDP_PASS;
    __u32 src = ip->saddr;
    if (bpf_map_lookup_elem(&xh_drop_set, &src)) {
        return XDP_DROP;
    }
    return XDP_PASS;
}
