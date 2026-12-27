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
    XH_EV_NET_CLOSE      = 26,
    XH_EV_UDP_CLOSE      = 27,
    XH_EV_NET_ACCEPT     = 28,
    XH_EV_PROC_FORK      = 29,
    XH_EV_DNS_QUERY      = 30,
    XH_EV_DNS_ANSWER     = 31,
    XH_EV_FCGI_CTL       = 32,
    XH_EV_FCGI_UNIX      = 33,
    XH_EV_FILE_WRITE     = 34,
    XH_EV_FILE_TAINT_HIT = 35,
    XH_EV_CGROUP_MOVE    = 36,
    XH_EV_UNIX_CONNECT   = 37,
};

/* Kind flag bits. Bit 31 marks the v2 process-generation extension; bit 30
   (always set together with bit 31) marks the v3 lineage extension that adds
   the parent generation and both PID-namespace inode numbers. */
#define XH_HDR_V2_FLAG (1U << 31)
#define XH_HDR_V3_FLAG (1U << 30)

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
    /* v3 lineage extension (kind bit 30). parent_* describe real_parent's
       thread-group leader; pid_ns_inum is the PID namespace the current
       process itself lives in (task_active_pid_ns), NOT
       nsproxy->pid_ns_for_children, which diverges after unshare(CLONE_NEWPID). */
    __u64 parent_start_boot_ns;
    __u32 pid_ns_inum;
    __u32 parent_pid_ns_inum;
};

_Static_assert(sizeof(struct xh_event_hdr) == 88, "xh_event_hdr v3 layout");

#define XH_ARGV_MAX 1024
struct xh_proc_spawn {
    struct xh_event_hdr hdr;
    char  filename[XH_PATH_MAX];
    __u32 from_memfd;
    __u32 stdin_is_socket;
    __u32 stdout_is_socket;
    /* P2b-D audit session identity of the exec'ing task: task->loginuid.val
       and task->sessionid, set by pam_loginuid at login and inherited across
       fork/exec/sudo/su. 0xFFFFFFFF in either = unset or not compiled in. */
    __u32 audit_loginuid;
    __u32 audit_sessionid;
    /* P2b-G: the executed image's inode (current->mm->exe_file, i.e. the
       interpreter for a script exec) and whether it is in xh_written_inodes
       (valid generation, younger than the configured max age). */
    __u64 exe_ino;
    __u32 exe_dev;
    __u32 written_hit;
    /* argv captured in the kernel at exec time (current->mm->arg_start..arg_end,
       read from the NEW image's stack right after the exec committed), so a
       process that exits before userspace decodes the record keeps its argv.
       argv_len is the number of valid bytes in argv (NUL separated, as in
       /proc/<pid>/cmdline); 0 = not captured (userspace falls back to /proc).
       argv_flags bit0 = the argument area was longer than XH_ARGV_MAX. */
    __u32 argv_len;
    __u32 argv_flags;
    char  argv[XH_ARGV_MAX];
};

/* Payload offsets decoded by sensors/ebpf/decoder.go (relative to hdr end). */
_Static_assert(__builtin_offsetof(struct xh_proc_spawn, from_memfd) == 88 + 256, "spawn from_memfd layout");
_Static_assert(__builtin_offsetof(struct xh_proc_spawn, audit_loginuid) == 88 + 268, "spawn audit layout");
_Static_assert(__builtin_offsetof(struct xh_proc_spawn, exe_ino) == 88 + 280, "spawn exe_ino layout");
_Static_assert(__builtin_offsetof(struct xh_proc_spawn, written_hit) == 88 + 292, "spawn written_hit layout");
_Static_assert(__builtin_offsetof(struct xh_proc_spawn, argv_len) == 88 + 296, "spawn argv_len layout");
_Static_assert(__builtin_offsetof(struct xh_proc_spawn, argv) == 88 + 304, "spawn argv layout");
_Static_assert(sizeof(struct xh_proc_spawn) == 88 + 304 + XH_ARGV_MAX, "spawn payload size");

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
    __u8  saddr[16]; // local address (v4 in [12..15]); zero when unknown
    /* UDPTAG: the socket's IP protocol (sk_protocol): 6 tcp, 17 udp, 0 not
       resolved (the userspace decoder then leaves the record untagged). Set by
       sys_enter_connect / tcp_connect / sys_enter_bind. Offset 88+40. */
    __u8  proto;
    __u8  _pad[7];
};

struct xh_net_close_evt {
    struct xh_event_hdr hdr;
    __u32 family;
    __u32 protocol;
    __u8 daddr[16];
    __u16 dport;
    __u16 sport;
    __u8 saddr[16]; // local address (v4 in [12..15])
};

struct xh_bpf_syscall_evt {
    struct xh_event_hdr hdr;
    __u32 cmd;
};

/* Inbound TCP accept, emitted from the return of inet_csk_accept in the
   accepting task's context. Prefix matches xh_net_evt (daddr/dport = remote
   peer, sport = local port) so userspace joins it with byte/close events
   that use the same socket-perspective tuple. */
struct xh_net_accept_evt {
    struct xh_event_hdr hdr;
    __u32 family;
    __u8  daddr[16];
    __u16 dport;
    __u16 sport;
    __u8  saddr[16];
};

/* New thread group created by fork/clone without CLONE_THREAD. hdr describes
   the forking PARENT (current); the child_* fields describe the new process. */
struct xh_proc_fork_evt {
    struct xh_event_hdr hdr;
    __u32 child_pid;
    __u32 child_pid_ns_inum;
    __u64 child_start_boot_ns;
    __u64 child_cgroup_id;
    /* The child's real_parent, read from the child task. Equals the header's
       process for a plain fork; differs for clone(CLONE_PARENT) (the parent is
       then the forking task's own parent). Zero fields = unknown. */
    __u32 real_ppid;
    __u32 real_parent_pid_ns_inum;
    __u64 real_parent_start_boot_ns;
    /* P2b-D: the CHILD's audit session identity (inherited from the forker at
       copy_process time). 0xFFFFFFFF = unset or not compiled in. */
    __u32 child_audit_loginuid;
    __u32 child_audit_sessionid;
};

/* Payload offsets decoded by sensors/ebpf/decoder.go (relative to hdr end). */
_Static_assert(__builtin_offsetof(struct xh_proc_fork_evt, child_start_boot_ns) == 88 + 8, "fork payload layout");
_Static_assert(__builtin_offsetof(struct xh_proc_fork_evt, real_ppid) == 88 + 24, "fork real-parent layout");
_Static_assert(__builtin_offsetof(struct xh_proc_fork_evt, child_audit_loginuid) == 88 + 40, "fork audit layout");
_Static_assert(sizeof(struct xh_proc_fork_evt) == 88 + 48, "fork payload size");
_Static_assert(__builtin_offsetof(struct xh_net_accept_evt, saddr) == 88 + 24, "accept payload layout");

/* Per-socket byte counters emitted by kretprobes after successful
   TCP/UDP send and receive calls. */
struct xh_net_bytes_evt {
    struct xh_event_hdr hdr;
    __u32 family;
    __u8  daddr[16];
    __u16 dport;
    __u16 sport;
    __u32 bytes;
    __u8  dir;
	__u8  quic;
	__u8  protocol;
	__u8  _pad;
	__u8  saddr[16]; /* local address (v4 in [12..15]); offset 32 */
};
_Static_assert(__builtin_offsetof(struct xh_net_bytes_evt, saddr) == 88 + 32, "net_bytes payload layout");
_Static_assert(__builtin_offsetof(struct xh_net_close_evt, saddr) == 88 + 28, "net_close payload layout");
_Static_assert(__builtin_offsetof(struct xh_net_evt, saddr) == 88 + 24, "net payload layout");
_Static_assert(__builtin_offsetof(struct xh_net_evt, proto) == 88 + 40, "net payload proto layout");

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

/* xh_fcgi_ctl_evt — FastCGI request-boundary markers (P2b-E). A BEGIN_REQUEST
   record header read by the worker (recv, dir=0) opens a request; an
   END_REQUEST record at the tail of a worker send (dir=1) closes it. Fixed
   8-byte payload: the pipeline's per-worker request state machine consumes
   them in ring order. */
struct xh_fcgi_ctl_evt {
    struct xh_event_hdr hdr;
    __u8  rec_type;     // 1 = FCGI_BEGIN_REQUEST, 3 = FCGI_END_REQUEST
    __u8  dir;          // 0 = recv (worker read it), 1 = send (worker wrote it)
    __u16 request_id;   // FastCGI requestId, host byte order
    __u8  flags;        // BEGIN_REQUEST flags (FCGI_KEEP_CONN = 1); valid iff have_flags
    __u8  have_flags;
    __u16 pad;
};

/* xh_fcgi_unix_evt — FastCGI PARAMS over an AF_UNIX stream socket (P2b-F).
   side 1 = SERVER: the worker's accepted socket read a PARAMS record (same
   framing-validated capture as the TCP path). side 0 = CLIENT: a process wrote
   BEGIN_REQUEST+PARAMS as the head of a write to a socket whose peer is the
   configured FastCGI listener (this is nginx's write; any process connecting to
   the socket produces one, userspace decides who it is). sk / peer / ino are
   OPAQUE kernel identities (socket pointers; the listener's socket-file inode):
   they are only compared, never dereferenced. A client's {sk, peer} equals the
   server's {peer, sk} for one connection. clen = the PARAMS record content
   length; buf_len bit 31 = the capture is shorter than clen. */
struct xh_fcgi_unix_evt {
    struct xh_event_hdr hdr;
    __u64 sk;
    __u64 peer;
    __u64 ino;
    __u32 dev;
    __u8  side;
    __u8  _pad[3];
    __u32 clen;
    __u32 buf_len;
    __u8  buf[XH_FCGI_BUF_MAX];
};
_Static_assert(__builtin_offsetof(struct xh_fcgi_unix_evt, sk) == 88, "fcgi unix layout");
_Static_assert(__builtin_offsetof(struct xh_fcgi_unix_evt, buf) == 88 + 40, "fcgi unix buf layout");
_Static_assert(sizeof(struct xh_fcgi_unix_evt) == 88 + 40 + XH_FCGI_BUF_MAX, "fcgi unix size");

/* The 1024-byte capture cut off REMOTE_ADDR/REMOTE_PORT when a long
   QUERY_STRING/REQUEST_URI/DOCUMENT_URI precedes them in fastcgi.conf order
   (client-controlled -> an attribution DoS). Captures that need more than
   XH_FCGI_BUF_MAX bytes are emitted as this LARGER record of the SAME kind and
   layout prefix (userspace reads buf_len, never the struct size), so a typical
   request still costs one 1128-byte ring record; only the long-query requests
   cost 2152. Both ends cap at XH_FCGI_UNIX_BIG_MAX and hash the same bounded
   prefix (clen + captured bytes). */
#define XH_FCGI_UNIX_BIG_MAX 2048
struct xh_fcgi_unix_big_evt {
    struct xh_event_hdr hdr;
    __u64 sk;
    __u64 peer;
    __u64 ino;
    __u32 dev;
    __u8  side;
    __u8  _pad[3];
    __u32 clen;
    __u32 buf_len;
    __u8  buf[XH_FCGI_UNIX_BIG_MAX];
};
_Static_assert(__builtin_offsetof(struct xh_fcgi_unix_big_evt, buf) == 88 + 40, "fcgi unix big buf layout");
_Static_assert(sizeof(struct xh_fcgi_unix_big_evt) == 88 + 40 + XH_FCGI_UNIX_BIG_MAX, "fcgi unix big size");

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
   observe a record. Ring-buffer exhaustion does not surface as a Read error.
   Index 0 = reserve attempts, 1 = reserve/admission drops, 2 = fork events
   suppressed by the per-CPU fork rate guard (evidence loss, not a ring drop).
   3 = DNS captures suppressed by the per-CPU DNS rate guard, 4 = DNS capture
   context/socket map admission failures (both: DNS attribution loss).
   5/6/7 = per-priority ring-buffer loss (see xh_reserve_lo): 5 = LOW events
   shed at admission because the ring is more than half full (headroom kept
   for HIGH events), 6 = LOW reserve failures, 7 = HIGH reserve failures (the
   evasion signal). Index 1 stays the aggregate of 5+6+7. */
#define XH_STAT_FORK_RATE_LIMITED 2
#define XH_STAT_LOW_SHED          5
#define XH_STAT_LOW_RESERVE_FAIL  6
#define XH_STAT_HIGH_RESERVE_FAIL 7
#define XH_STAT_DNS_RATE_LIMITED  3
#define XH_STAT_DNS_ADMISSION     4
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 8);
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

static __always_inline void xh_rb_inc(__u32 idx) {
    __u64 *count = bpf_map_lookup_elem(&xh_reserve_stats, &idx);
    if (count) __sync_fetch_and_add(count, 1);
}

/* Priority-aware reserve. xh_reserve() is the HIGH class (exec, connect,
   accept, privilege/module/ptrace/bpf/mount, DNS, FastCGI, ...): it only
   fails when the whole ring is full. xh_reserve_lo() is the LOW (bulk) class
   (plain file-chain write, net bytes, SSL read, net close): it is shed
   while the ring is more than half full, so a flood of bulk events can never
   consume the headroom a later HIGH event needs. Honest limit: a flood of
   HIGH events (e.g. exec storm) can still fill the ring; that is counted in
   index 7. */
/* ---- Scoped collection (docs/SCOPED_LOSSLESS_TELEMETRY_PLAN_2026-12-01.md,
   mechanism M1). In scope mode the sensor emits events ONLY for processes in
   a registered workload's cage slice; every other process on the host costs
   one helper call and one hash lookup and never reaches the ring buffer.

   xh_scope_mode[0]: 0 = host-wide (legacy, everything is in scope),
                     1 = workloads only.
   xh_scope: cage-slice cgroup id -> workload id. The slice sits at a fixed
   depth, /xhelix.slice/xhelix-<name>.slice = ancestor level 2 (root is 0),
   so membership is one ancestor lookup whatever the process's own depth.
   xh_scope_stats[0] = events of out-of-scope processes (not emitted; this is
   filtering, NOT loss), [1] = in-scope reserve attempts, [2] = slices put in
   scope by the cgroup_mkdir tracepoint (not by the userspace refresh).

   Scope follows the CURRENT task. A socket closed by an out-of-scope process
   on behalf of an in-scope one: its pending flow BYTES are still reported (on
   behalf of the flow's owner, see xh_flow_drain), but its net_close record is
   not (documented limit). */
#define XH_SCOPE_LEVEL 2
/* xh_scope_mode[1] = how many slices are in scope (written by userspace); the
   per-workload ring fairness below is only enforced when it is >= 2. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u32);
} xh_scope_mode SEC(".maps");

/* Registered slice NAMES: FNV-1a 64 of the cgroup path of a slice, e.g.
   "/xhelix.slice/xhelix-app1.slice" -> workload index. The cgroup_mkdir
   tracepoint below uses it to put a slice into xh_scope AT CREATION TIME, so
   a process started in a brand-new (or recreated) slice is in scope from its
   first instruction instead of after the next userspace refresh. */
#define XH_SLICE_PATH_MAX 96
/* The value carries the FULL registered path: the 64-bit FNV key is only an
   index, and the hook compares the path bytes, so a cgroup crafted to collide
   with a registered slice's hash is NOT put in scope under its identity. */
struct xh_scope_name {
    __u32 idx;
    __u32 len; /* path length without the NUL */
    char  path[XH_SLICE_PATH_MAX];
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, struct xh_scope_name);
} xh_scope_names SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, __u32);
} xh_scope SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 3);
    __type(key, __u32);
    __type(value, __u64);
} xh_scope_stats SEC(".maps");

/* Exact per-workload accounting (plan mechanism M2). Keyed by the cage-slice
   cgroup id; userspace creates the entry when the slice enters scope.
   emitted = events written to the ring for this workload; lost = events of
   this workload the kernel could NOT write (ring full, or LOW shed). In
   scoped mode the userspace consumer applies back-pressure and never
   drops, so `lost` is the single, exact place where a workload's events can
   disappear, and it names the workload. */
struct xh_scope_acct {
    __u64 emitted;
    __u64 lost;
    __u64 lost_bytes;    /* flow bytes the kernel could not report (see xh_flow_flush) */
    __u64 flow_fallback; /* byte reports that bypassed aggregation (xh_flow_agg full or over this workload's share) */
    __u64 used;          /* ring bytes this workload wrote since it last saw the ring under 1/4 full (fairness) */
    __u32 flows;         /* live xh_flow_agg entries of this workload */
    __u32 _pad;
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, struct xh_scope_acct);
} xh_scope_acct SEC(".maps");

static __always_inline void xh_scope_inc(__u32 idx) {
    __u64 *v = bpf_map_lookup_elem(&xh_scope_stats, &idx);
    if (v) (*v)++;
}

/* 1 = emit. In scope mode an unreadable cgroup is out of scope (fail closed
   for collection: nothing of an unidentified process is recorded). */
/* Returns 1 when the current task is in scope. *slice is set to the cage
   slice id in scoped mode and to 0 in host mode. */
static __always_inline int xh_scope_lookup(__u64 *slice) {
    __u32 zero = 0;
    *slice = 0;
    __u32 *mode = bpf_map_lookup_elem(&xh_scope_mode, &zero);
    if (!mode || !*mode)
        return 1;
    __u64 id = bpf_get_current_ancestor_cgroup_id(XH_SCOPE_LEVEL);
    if (!id || !bpf_map_lookup_elem(&xh_scope, &id))
        return 0;
    *slice = id;
    return 1;
}

static __always_inline int xh_scope_member(void) {
    __u64 slice;
    return xh_scope_lookup(&slice);
}

static __always_inline void xh_scope_account(__u64 slice, int lost) {
    if (!slice)
        return;
    struct xh_scope_acct *a = bpf_map_lookup_elem(&xh_scope_acct, &slice);
    if (!a)
        return;
    if (lost)
        __sync_fetch_and_add(&a->lost, 1);
    else
        __sync_fetch_and_add(&a->emitted, 1);
}

/* Counted form, used once per event at the reserve choke point. */
static __always_inline int xh_in_scope(__u64 *slice) {
    if (xh_scope_lookup(slice)) {
        xh_scope_inc(1);
        return 1;
    }
    xh_scope_inc(0);
    return 0;
}

/* Per-workload ring fairness. The ring is shared, so one workload that floods
   it (consumer slower than the producer, or stalled) would make every other
   workload lose events and be charged for it. When two or more workloads are in
   scope and the ring is more than 1/4 full, a workload may write only a bounded
   amount more before ITS events are shed (and charged to IT): LOW events after
   1/8 of the ring, HIGH events after 1/2. The workload's budget is refilled each
   time it sees the ring under 1/4 full. So a flooder is held to at most 3/4 of
   the ring and the rest stays available to the others. The counters are
   plain racy adds: the budget is approximate by design. Returns 1 = shed. */
static __always_inline int xh_fair_shed(__u64 slice, __u64 size, int low) {
    if (!slice)
        return 0;
    __u32 one = 1;
    __u32 *n = bpf_map_lookup_elem(&xh_scope_mode, &one);
    if (!n || *n < 2)
        return 0;
    struct xh_scope_acct *a = bpf_map_lookup_elem(&xh_scope_acct, &slice);
    if (!a)
        return 0;
    __u64 avail = bpf_ringbuf_query(&xh_events, BPF_RB_AVAIL_DATA);
    __u64 total = bpf_ringbuf_query(&xh_events, BPF_RB_RING_SIZE);
    if (avail * 4 <= total) {
        a->used = 0;
        return 0;
    }
    if (a->used > (low ? total / 8 : total / 2))
        return 1;
    __sync_fetch_and_add(&a->used, size);
    return 0;
}

/* The reserve itself, for a caller that already knows which workload the event
   belongs to (the slice is charged, not the current task's). fair = apply the
   per-workload fairness above. */
static __always_inline void *xh_reserve_core(__u64 size, __u64 slice, int low, int fair) {
    xh_rb_inc(0);
    if (low) {
        __u64 avail = bpf_ringbuf_query(&xh_events, BPF_RB_AVAIL_DATA);
        __u64 total = bpf_ringbuf_query(&xh_events, BPF_RB_RING_SIZE);
        if (avail * 2 > total) {
            xh_rb_inc(1);
            xh_rb_inc(XH_STAT_LOW_SHED);
            xh_scope_account(slice, 1);
            return 0;
        }
    }
    if (fair && xh_fair_shed(slice, size, low)) {
        xh_rb_inc(1);
        xh_rb_inc(low ? XH_STAT_LOW_SHED : XH_STAT_HIGH_RESERVE_FAIL);
        xh_scope_account(slice, 1);
        return 0;
    }
    void *event = bpf_ringbuf_reserve(&xh_events, size, 0);
    if (!event) {
        xh_rb_inc(1);
        xh_rb_inc(low ? XH_STAT_LOW_RESERVE_FAIL : XH_STAT_HIGH_RESERVE_FAIL);
    }
    xh_scope_account(slice, event ? 0 : 1);
    return event;
}

static __always_inline void *xh_reserve_prio(__u64 size, int low) {
    __u64 slice;
    if (!xh_in_scope(&slice))
        return 0;
    return xh_reserve_core(size, slice, low, 1);
}
static __always_inline void *xh_reserve(__u64 size) { return xh_reserve_prio(size, 0); }
static __always_inline void *xh_reserve_lo(__u64 size) { return xh_reserve_prio(size, 1); }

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

/* Socket peer + local address into two 16-byte network-order buffers (v4 in
   [12..15], v6 verbatim; an AF_INET6 socket bound to a v4-mapped peer carries
   ::ffff:a.b.c.d in skc_v6_daddr). Every v4 read goes through a __u32
   temporary: BPF_CORE_READ_INTO copies sizeof(*dst) bytes, so passing
   &buf[12] (a __u8 *) copies ONE byte (the xh_emit_net_close IPv4 bug).
   Both buffers are zeroed first. */
static __always_inline void xh_sock_addrs(struct sock *sk, __u16 family,
                                          __u8 (*peer)[16], __u8 (*local)[16]) {
    __builtin_memset(*peer, 0, 16);
    __builtin_memset(*local, 0, 16);
    if (family == 2) {
        __u32 d4 = 0, l4 = 0;
        BPF_CORE_READ_INTO(&d4, sk, __sk_common.skc_daddr);
        BPF_CORE_READ_INTO(&l4, sk, __sk_common.skc_rcv_saddr);
        __builtin_memcpy(&(*peer)[12], &d4, 4);
        __builtin_memcpy(&(*local)[12], &l4, 4);
    } else if (bpf_core_field_exists(sk->__sk_common.skc_v6_daddr)) {
        /* guarded: a kernel built without CONFIG_IPV6 has no skc_v6_* fields
           and an unguarded CO-RE read there makes the whole object fail to load */
        BPF_CORE_READ_INTO(peer, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8);
        BPF_CORE_READ_INTO(local, sk, __sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8);
    }
}

/* Unconnected UDP: the socket carries no peer, so take it from the message's
   sockaddr (msg_name): the destination on send (still valid at return), the
   source the kernel filled on receive. Only called when the socket's own peer
   is empty. v4 peers on an AF_INET6 socket are reported v4-mapped. */
static __always_inline void xh_udp_msg_peer(struct msghdr *msg, __u16 sk_family,
                                            __u8 (*peer)[16], __u16 *dport) {
    void *name = NULL;
    if (!msg) return;
    BPF_CORE_READ_INTO(&name, msg, msg_name);
    if (!name) return;
    __u16 fam = 0;
    if (bpf_probe_read_kernel(&fam, sizeof(fam), name) != 0) return;
    if (fam == 2) {
        struct sockaddr_in sin = {};
        if (bpf_probe_read_kernel(&sin, sizeof(sin), name) != 0) return;
        __builtin_memset(*peer, 0, 16);
        if (sk_family == 10) { (*peer)[10] = 0xff; (*peer)[11] = 0xff; }
        __builtin_memcpy(&(*peer)[12], &sin.sin_addr.s_addr, 4);
        *dport = bpf_ntohs(sin.sin_port);
    } else if (fam == 10 && sk_family == 10) {
        struct sockaddr_in6 sin6 = {};
        if (bpf_probe_read_kernel(&sin6, sizeof(sin6), name) != 0) return;
        __builtin_memcpy(*peer, &sin6.sin6_addr, 16);
        *dport = bpf_ntohs(sin6.sin6_port);
    }
}

static __always_inline int xh_addr_empty(__u8 (*a)[16]) {
    __u64 x, y;
    __builtin_memcpy(&x, &(*a)[0], 8);
    __builtin_memcpy(&y, &(*a)[8], 8);
    return (x | y) == 0;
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

/* xh_task_pidns_inum returns the inode number of the PID namespace the task
   itself lives in: task->thread_pid->numbers[thread_pid->level].ns->ns.inum
   (the kernel's task_active_pid_ns()). nsproxy->pid_ns_for_children is
   deliberately NOT used: after unshare(CLONE_NEWPID) it names the namespace
   of future children, not of the caller. Returns 0 (unknown) on any failure. */
#define XH_MAX_PID_NS_LEVEL 32
/* __noinline: a BPF-to-BPF subprogram. Inlining this walk into every
   xh_fill_hdr caller raised register pressure enough that clang spilled
   verifier-tracked bounds in later code (kprobe_tcp_sendmsg's DB capture
   length became "unbounded memory access" on 6.8). */
static __noinline __u32 xh_task_pidns_inum(struct task_struct *task) {
    if (!task) return 0;
    struct pid *p = BPF_CORE_READ(task, thread_pid);
    if (!p) return 0;
    unsigned int level = BPF_CORE_READ(p, level);
    if (level > XH_MAX_PID_NS_LEVEL) return 0;
    struct upid up = {};
    const void *slot = (const void *)p + bpf_core_field_offset(struct pid, numbers) +
                       (__u64)level * bpf_core_type_size(struct upid);
    if (bpf_probe_read_kernel(&up, sizeof(up), slot) != 0) return 0;
    if (!up.ns) return 0;
    return BPF_CORE_READ(up.ns, ns.inum);
}

static __always_inline void xh_fill_hdr(struct xh_event_hdr *h, __u32 kind) {
    h->ts_ns = bpf_ktime_get_ns();
    h->event_boot_ns = bpf_ktime_get_boot_ns();
    h->kind  = kind | XH_HDR_V2_FLAG | XH_HDR_V3_FLAG;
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
    h->parent_start_boot_ns = 0;
    h->pid_ns_inum = 0;
    h->parent_pid_ns_inum = 0;
    if (task) {
        struct task_struct *leader = BPF_CORE_READ(task, group_leader);
        if (leader)
            h->process_start_boot_ns = BPF_CORE_READ(leader, start_boottime);
        h->pid_ns_inum = xh_task_pidns_inum(task);
        struct task_struct *parent = BPF_CORE_READ(task, real_parent);
        if (parent) {
            h->ppid = BPF_CORE_READ(parent, tgid);
            struct task_struct *pleader = BPF_CORE_READ(parent, group_leader);
            if (pleader)
                h->parent_start_boot_ns = BPF_CORE_READ(pleader, start_boottime);
            h->parent_pid_ns_inum = xh_task_pidns_inum(parent);
        }
    }
}

/* Audit session identity (task->loginuid / task->sessionid). Both fields only
   exist under CONFIG_AUDIT; the CO-RE existence guard keeps the object
   loadable on a kernel without them (reported as unset). */
#define XH_AUDIT_UNSET 0xFFFFFFFFu
static __always_inline void xh_audit_session(struct task_struct *t, __u32 *loginuid, __u32 *sid) {
    *loginuid = XH_AUDIT_UNSET;
    *sid = XH_AUDIT_UNSET;
    if (!t) return;
    if (bpf_core_field_exists(t->loginuid))
        *loginuid = BPF_CORE_READ(t, loginuid.val);
    if (bpf_core_field_exists(t->sessionid))
        *sid = BPF_CORE_READ(t, sessionid);
}

// ---------------------------------------------------------------- programs


/* ===================================================================
   P2b-G file chains: download -> write -> exec.

   xh_written_inodes records, per (s_dev, i_ino), the WRITER's kernel identity
   when a process opens a regular file for writing and the file is in a
   droppable location class (an ancestor directory is in xh_fc_class_dirs) or
   already carries an exec bit; a chmod that adds an exec bit upgrades/creates
   the entry with the chmod-er. Lookups happen on (a) exec (tracepoint, via
   mm->exe_file), (b) every non-write security_file_open (exec-open of a
   script/binary, interpreter reads) and (c) mmap(PROT_EXEC) of a file. Only a
   HIT emits an event; untainted files never do. Entries are validated by
   i_generation (an inode number reused by a new file never inherits the old
   writer) and by age (xh_fc_cfg.max_age_ns, boot clock).
   No file CONTENT is ever read. The class walk compares directory inode
   numbers, never strings. */
/* Class walk depth. A bounded UNROLLED loop (not bpf_loop): it verifies and runs
   unchanged on the 5.15 floor and on 6.x, and the walk exits at the mount root
   or at the first class directory, so the cost is the file's real depth. Files
   deeper than this are a class miss (counted); mount roots under a class dir
   are armed as class dirs by userspace so a separate mount does not end the
   walk early. */
#define XH_FC_ANC_DEPTH       32
#define XH_FC_CLASS_UNKNOWN   255
#define XH_FC_REEMIT_NS       250000000ULL
#define XH_FC_WRITE_EVT_PER_WINDOW_PER_CPU 4096
#define XH_FC_WINDOW_NS       1000000000ULL

#define XH_FC_F_REWRITTEN      0x01
#define XH_FC_F_CHMOD_X        0x02
#define XH_FC_F_WRITER_UNKNOWN 0x04
#define XH_FC_F_EXEC_AT_WRITE  0x08
#define XH_FC_F_MULTI_WRITER   0x10

#define XH_FC_OP_EXEC_OPEN 0
#define XH_FC_OP_READ_OPEN 1
#define XH_FC_OP_MMAP_EXEC 2
#define XH_FC_OP_WRITE     1
#define XH_FC_OP_CHMOD     2
#define XH_FC_OP_FLOOD     3

enum xh_fc_stat {
    XH_FC_S_WRITES_SEEN = 0,
    XH_FC_S_INSERTS,
    XH_FC_S_UPDATES,
    XH_FC_S_CLASS_MISS,
    XH_FC_S_MAP_ERR,
    XH_FC_S_HITS,
    XH_FC_S_HIT_DEDUP,
    XH_FC_S_AGE_EXPIRED,
    XH_FC_S_STALE_GEN,
    XH_FC_S_CHMOD_SEEN,
    XH_FC_S_CHMOD_UPGRADE,
    XH_FC_S_CHMOD_INSERT,
    XH_FC_S_WRITE_EVENTS,
    XH_FC_S_WRITE_RATELIMITED,
    XH_FC_S_SPAWN_HIT,
    XH_FC_S_REWRITTEN,
    XH_FC_S_WRITE_RESERVE_FAIL,
    XH_FC_S_HIT_RESERVE_FAIL,
    XH_FC_S_EXEC_AT_WRITE,
    XH_FC_S_MMAP_EXEC_HITS,
    XH_FC_S_PROT_INSERTS,           /* entries stored in the protected map */
    XH_FC_S_PROT_FULL,              /* protected insert refused: map full */
    XH_FC_S_PROT_BUDGET,            /* protected insert refused: writer budget */
    XH_FC_S_NEW_PLAIN,              /* new key inserted in the plain LRU */
    XH_FC_S_MOVED_TO_PROT,          /* plain entry promoted (deleted from LRU) */
    XH_FC_S_FLOOD_DROPPED,          /* insert dropped: writer over its budget */
    XH_FC_S_FLOOD_EVENTS,           /* write_flood events emitted */
    XH_FC_S_READ_PREFILTERED,       /* read hits not emitted: reader exe not an interpreter/copier */
    XH_FC_S_EXECS_NOT_IN_MAP,       /* exec of a file under a class dir that is in neither map */
    XH_FC_S_MAX = 32,
};

struct xh_fc_key {
    __u64 ino;
    __u32 dev;
    __u32 _pad;
};

struct xh_fc_val {
    __u64 first_write_ns;   /* boot clock */
    __u64 last_write_ns;
    __u64 writer_start;     /* writer thread-group leader start_boottime */
    __u64 writer_cgroup;
    __u64 chmod_start;
    __u32 writer_pid;
    __u32 writer_pidns;
    __u32 chmod_pid;
    __u32 chmod_pidns;
    __u32 gen;              /* inode->i_generation */
    __u32 flags;
    __u32 class_idx;
    __u32 _pad;
};
_Static_assert(sizeof(struct xh_fc_val) == 72, "xh_fc_val layout");

struct xh_fc_cfg_t {
    __u32 enabled;
    __u32 reader_filter;    /* 1 = read hits only for readers whose exe inode is in xh_fc_reader_exes */
    __u64 max_age_ns;
};

struct xh_fc_seen_key {
    __u64 ino;
    __u64 start;
    __u32 dev;
    __u32 pid;
    __u32 op;
    __u32 _pad;
};

struct xh_fc_write_evt {
    struct xh_event_hdr hdr;      /* the WRITER (or chmod-er) */
    __u64 ino;
    __u32 dev;
    __u32 gen;
    __u64 first_write_ns;
    __u64 last_write_ns;
    __u32 flags;
    __u32 op;
    __u32 class_idx;
    __u32 _pad;
};
_Static_assert(sizeof(struct xh_fc_write_evt) == 88 + 48, "file_write payload size");

struct xh_fc_hit_evt {
    struct xh_event_hdr hdr;      /* the READER / EXECUTOR */
    __u64 ino;
    __u32 dev;
    __u32 gen;
    __u64 first_write_ns;
    __u64 last_write_ns;
    __u64 writer_start;
    __u64 writer_cgroup;
    __u64 chmod_start;
    __u32 writer_pid;
    __u32 writer_pidns;
    __u32 chmod_pid;
    __u32 chmod_pidns;
    __u32 flags;
    __u32 op;
    __u32 class_idx;
    __u32 _pad;
    __u64 now_ns;
    char  path[XH_PATH_MAX];
};
_Static_assert(__builtin_offsetof(struct xh_fc_hit_evt, writer_pid) == 88 + 56, "file_taint_hit layout");
_Static_assert(__builtin_offsetof(struct xh_fc_hit_evt, now_ns) == 88 + 88, "file_taint_hit now layout");
_Static_assert(sizeof(struct xh_fc_hit_evt) == 88 + 96 + 256, "file_taint_hit payload size");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct xh_fc_key);
    __type(value, struct xh_fc_val);
} xh_written_inodes SEC(".maps");

/* PROTECTED entries: files that carry (or gain) an exec bit. A plain LRU entry
   is evictable by ordinary class-directory churn (~70k distinct writes in /tmp,
   a build, an apt upgrade); these are not: a non-LRU hash, bounded, with its own
   per-writer insert budget, cleaned by TTL from userspace. A full map refuses
   the insert (xh_fc_stats.prot_full) rather than evicting. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, struct xh_fc_key);
    __type(value, struct xh_fc_val);
} xh_fc_protected SEC(".maps");

/* Executable inodes (s_dev, i_ino) whose plain READ of a tracked file counts:
   interpreters and copiers resolved by userspace from the canonical reader
   list. Keyed by inode, never by comm (a comm is attacker-set). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 512);
    __type(key, struct xh_fc_key);
    __type(value, __u8);
} xh_fc_reader_exes SEC(".maps");

/* Per writer generation insert budget per minute (class writes and protected
   inserts), so one process cannot evict the table by itself. */
struct xh_fc_bkey {
    __u64 start;
    __u32 pid;
    __u32 _pad;
};
struct xh_fc_bval {
    __u64 window_start;
    __u32 writes;
    __u32 prot;
    __u32 flooded;
    __u32 _pad;
};
#define XH_FC_WRITER_BUDGET     4096
#define XH_FC_PROT_BUDGET       8192
#define XH_FC_BUDGET_WINDOW_NS  60000000000ULL
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct xh_fc_bkey);
    __type(value, struct xh_fc_bval);
} xh_fc_budget SEC(".maps");

/* Droppable-class directories: (s_dev, i_ino) of each directory -> class idx.
   Userspace resolves the configured globs and refreshes them. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct xh_fc_key);
    __type(value, __u32);
} xh_fc_class_dirs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct xh_fc_cfg_t);
} xh_fc_cfg SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, XH_FC_S_MAX);
    __type(key, __u32);
    __type(value, __u64);
} xh_fc_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 16);
    __type(key, __u32);
    __type(value, __u64);
} xh_fc_class_writes SEC(".maps");

/* Dedupe: a (writer, inode) pair re-emits a file_write at most every
   XH_FC_REEMIT_NS; a (reader, inode, op) triple emits one hit ever. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, struct xh_fc_seen_key);
    __type(value, __u64);
} xh_fc_write_seen SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, struct xh_fc_seen_key);
    __type(value, __u8);
} xh_fc_hit_seen SEC(".maps");

struct xh_fc_rl_t {
    __u64 window_start_ns;
    __u64 count;
};
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct xh_fc_rl_t);
} xh_fc_rl SEC(".maps");

static __always_inline void xh_fc_stat(__u32 idx) {
    __u64 *c = bpf_map_lookup_elem(&xh_fc_stats, &idx);
    if (c) *c += 1;
}

static __always_inline int xh_fc_write_admit(void) {
    __u32 zero = 0;
    struct xh_fc_rl_t *rl = bpf_map_lookup_elem(&xh_fc_rl, &zero);
    if (!rl) return 1;
    __u64 now = bpf_ktime_get_ns();
    if (now - rl->window_start_ns >= XH_FC_WINDOW_NS) {
        rl->window_start_ns = now;
        rl->count = 0;
    }
    if (rl->count >= XH_FC_WRITE_EVT_PER_WINDOW_PER_CPU) {
        xh_fc_stat(XH_FC_S_WRITE_RATELIMITED);
        return 0;
    }
    rl->count++;
    return 1;
}

/* Filesystems whose "regular files" are never droppers (and are written
   constantly): skipped before any other work. */
static __always_inline int xh_fc_pseudo_fs(struct super_block *sb) {
    __u64 m = BPF_CORE_READ(sb, s_magic);
    return m == 0x9fa0 /* proc */ || m == 0x62656572 /* sysfs */ ||
           m == 0x63677270 /* cgroup2 */ || m == 0x27e0eb /* cgroup */ ||
           m == 0x64626720 /* debugfs */ || m == 0x74726163 /* tracefs */ ||
           m == 0x1cd1 /* devpts */ || m == 0xcafe4a11 /* bpf */ ||
           m == 0x73636673 /* securityfs */;
}

/* Walk the parent chain of dentry d (not d itself) up to the filesystem root;
   report the class of the first ancestor directory present in xh_fc_class_dirs. */
static __always_inline int xh_fc_class_of(struct dentry *d, __u32 dev, __u32 *cls) {
    struct xh_fc_key k = {};
    k.dev = dev;
#pragma unroll
    for (int i = 0; i < XH_FC_ANC_DEPTH; i++) {
        if (!d) return 0;
        struct dentry *p = BPF_CORE_READ(d, d_parent);
        if (!p) return 0;
        struct inode *pi = BPF_CORE_READ(p, d_inode);
        if (pi) {
            k.ino = BPF_CORE_READ(pi, i_ino);
            __u32 *v = bpf_map_lookup_elem(&xh_fc_class_dirs, &k);
            if (v) { *cls = *v; return 1; }
        }
        if (p == d) return 0;
        d = p;
    }
    return 0;
}

/* Valid, non-expired entry for the key, or NULL (stats say why). */
/* Protected map first, then the plain LRU. *prot reports which one held it. */
static __always_inline struct xh_fc_val *xh_fc_lookup(struct xh_fc_key *k, int *prot) {
    struct xh_fc_val *v = bpf_map_lookup_elem(&xh_fc_protected, k);
    if (v) { if (prot) *prot = 1; return v; }
    if (prot) *prot = 0;
    return bpf_map_lookup_elem(&xh_written_inodes, k);
}

static __always_inline struct xh_fc_val *xh_fc_valid(struct xh_fc_key *k, __u32 gen, __u64 now) {
    struct xh_fc_val *v = xh_fc_lookup(k, NULL);
    if (!v) return NULL;
    if (v->gen != gen) { xh_fc_stat(XH_FC_S_STALE_GEN); return NULL; }
    __u32 zero = 0;
    struct xh_fc_cfg_t *cfg = bpf_map_lookup_elem(&xh_fc_cfg, &zero);
    if (cfg && cfg->max_age_ns && now - v->last_write_ns > cfg->max_age_ns) {
        xh_fc_stat(XH_FC_S_AGE_EXPIRED);
        return NULL;
    }
    return v;
}

static __always_inline void xh_fc_identity(struct task_struct *task, __u32 *pid, __u64 *start, __u32 *pidns, __u64 *cg) {
    *pid = bpf_get_current_pid_tgid() >> 32;
    *start = 0;
    *pidns = 0;
    *cg = bpf_get_current_cgroup_id();
    if (task) {
        struct task_struct *leader = BPF_CORE_READ(task, group_leader);
        if (leader) *start = BPF_CORE_READ(leader, start_boottime);
        *pidns = xh_task_pidns_inum(task);
    }
}

static __always_inline void xh_fc_emit_write(struct xh_fc_key *k, struct xh_fc_val *v, __u32 op, __u64 now) {
    struct xh_fc_seen_key sk = {};
    sk.ino = k->ino; sk.dev = k->dev; sk.op = op;
    sk.pid = bpf_get_current_pid_tgid() >> 32;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *leader = task ? BPF_CORE_READ(task, group_leader) : NULL;
    if (leader) sk.start = BPF_CORE_READ(leader, start_boottime);
    __u64 *last = bpf_map_lookup_elem(&xh_fc_write_seen, &sk);
    if (last && now - *last < XH_FC_REEMIT_NS) return;
    bpf_map_update_elem(&xh_fc_write_seen, &sk, &now, BPF_ANY);
    if (!xh_fc_write_admit()) return;
    /* only a plain write is LOW (reconstructible: the later taint-hit record
       carries the writer identity itself). chmod (dropper step) is HIGH. */
    struct xh_fc_write_evt *e = xh_reserve_prio(sizeof(*e), op == XH_FC_OP_WRITE);
    if (!e) { xh_fc_stat(XH_FC_S_WRITE_RESERVE_FAIL); return; }
    xh_fill_hdr(&e->hdr, XH_EV_FILE_WRITE);
    e->ino = k->ino; e->dev = k->dev; e->gen = v->gen;
    e->first_write_ns = v->first_write_ns;
    e->last_write_ns = v->last_write_ns;
    e->flags = v->flags; e->op = op; e->class_idx = v->class_idx; e->_pad = 0;
    bpf_ringbuf_submit(e, 0);
    xh_fc_stat(XH_FC_S_WRITE_EVENTS);
}

/* Per-writer-generation insert budget. kind 0 = plain class write, 1 =
   protected insert. Returns 1 to admit. The FIRST refusal in a window sets
   *first so the caller emits a write_flood event for that writer (first refusal
   and every 256th in the window). The counters
   are not atomic across CPUs: the budget is approximate by design. */
static __always_inline int xh_fc_budget_take(__u32 pid, __u64 start, __u64 now, int kind, int *first) {
    struct xh_fc_bkey bk = {};
    bk.pid = pid; bk.start = start;
    struct xh_fc_bval *b = bpf_map_lookup_elem(&xh_fc_budget, &bk);
    if (!b) {
        struct xh_fc_bval nb = {};
        nb.window_start = now;
        bpf_map_update_elem(&xh_fc_budget, &bk, &nb, BPF_NOEXIST);
        b = bpf_map_lookup_elem(&xh_fc_budget, &bk);
        if (!b) return 1;
    }
    if (now - b->window_start >= XH_FC_BUDGET_WINDOW_NS) {
        b->window_start = now; b->writes = 0; b->prot = 0; b->flooded = 0;
    }
    if (kind == 0) {
        if (b->writes >= XH_FC_WRITER_BUDGET) goto refuse;
        b->writes++;
        return 1;
    }
    if (b->prot >= XH_FC_PROT_BUDGET) goto refuse;
    b->prot++;
    return 1;
refuse:
    /* the first refusal of a window and every 256th after it report: one event
       can be lost to ring pressure, and a flooder is by definition the thing
       creating that pressure */
    b->flooded++;
    if (b->flooded == 1 || (b->flooded & 255) == 0) *first = 1;
    return 0;
}

static __always_inline void xh_fc_emit_flood(__u64 now) {
    if (!xh_scope_member())
        return; /* filtered, not lost */
    struct xh_fc_write_evt *e = xh_reserve(sizeof(*e));
    if (!e) { xh_fc_stat(XH_FC_S_WRITE_RESERVE_FAIL); return; }
    xh_fill_hdr(&e->hdr, XH_EV_FILE_WRITE);
    e->ino = 0; e->dev = 0; e->gen = 0;
    e->first_write_ns = now; e->last_write_ns = now;
    e->flags = 0; e->op = XH_FC_OP_FLOOD; e->class_idx = XH_FC_CLASS_UNKNOWN; e->_pad = 0;
    bpf_ringbuf_submit(e, 0);
    xh_fc_stat(XH_FC_S_FLOOD_EVENTS);
}

/* Store nv: exec-bit / chmod+x entries go to the protected map (budgeted, never
   LRU-evicted); everything else to the plain LRU. was_prot: the key currently
   lives in the protected map (updates stay there, no budget). want_prot: the
   caller allows promotion. Returns 0 on success, 1 when the insert was dropped
   for a writer over budget (flood event emitted). */
static __always_inline int xh_fc_store(struct xh_fc_key *k, struct xh_fc_val *nv, int was_prot, int in_plain, int want_prot,
                                       __u32 pid, __u64 start, __u64 now) {
    if (was_prot || (want_prot && (nv->flags & (XH_FC_F_EXEC_AT_WRITE | XH_FC_F_CHMOD_X)))) {
        int first = 0;
        if (was_prot || xh_fc_budget_take(pid, start, now, 1, &first)) {
            if (bpf_map_update_elem(&xh_fc_protected, k, nv, BPF_ANY) == 0) {
                if (!was_prot) xh_fc_stat(XH_FC_S_PROT_INSERTS);
                if (in_plain) {
                    bpf_map_delete_elem(&xh_written_inodes, k);
                    xh_fc_stat(XH_FC_S_MOVED_TO_PROT);
                }
                return 0;
            }
            xh_fc_stat(XH_FC_S_PROT_FULL);
        } else {
            xh_fc_stat(XH_FC_S_PROT_BUDGET);
            xh_fc_stat(XH_FC_S_FLOOD_DROPPED);
            if (first) xh_fc_emit_flood(now);
            return 1;
        }
    }
    if (bpf_map_update_elem(&xh_written_inodes, k, nv, BPF_ANY) != 0) {
        xh_fc_stat(XH_FC_S_MAP_ERR);
        return 1;
    }
    if (!in_plain) xh_fc_stat(XH_FC_S_NEW_PLAIN);
    return 0;
}

/* Reader/executor hit: one event per (reader generation, inode, op). */
static __always_inline struct xh_fc_hit_evt *xh_fc_hit_begin(struct xh_fc_key *k, struct xh_fc_val *v, __u32 op, __u64 now) {
    struct xh_fc_seen_key sk = {};
    sk.ino = k->ino; sk.dev = k->dev; sk.op = op;
    sk.pid = bpf_get_current_pid_tgid() >> 32;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *leader = task ? BPF_CORE_READ(task, group_leader) : NULL;
    if (leader) sk.start = BPF_CORE_READ(leader, start_boottime);
    __u8 one = 1;
    if (bpf_map_update_elem(&xh_fc_hit_seen, &sk, &one, BPF_NOEXIST) != 0) {
        xh_fc_stat(XH_FC_S_HIT_DEDUP);
        return NULL;
    }
    if (!xh_scope_member())
        return NULL; /* filtered, not lost */
    struct xh_fc_hit_evt *e = xh_reserve(sizeof(*e));
    if (!e) { xh_fc_stat(XH_FC_S_HIT_RESERVE_FAIL); return NULL; }
    xh_fill_hdr(&e->hdr, XH_EV_FILE_TAINT_HIT);
    e->ino = k->ino; e->dev = k->dev; e->gen = v->gen;
    e->first_write_ns = v->first_write_ns;
    e->last_write_ns = v->last_write_ns;
    e->writer_start = v->writer_start;
    e->writer_cgroup = v->writer_cgroup;
    e->chmod_start = v->chmod_start;
    e->writer_pid = v->writer_pid;
    e->writer_pidns = v->writer_pidns;
    e->chmod_pid = v->chmod_pid;
    e->chmod_pidns = v->chmod_pidns;
    e->flags = v->flags;
    e->op = op;
    e->class_idx = v->class_idx;
    e->_pad = 0;
    e->now_ns = now;
    e->path[0] = 0;
    return e;
}

/* The current task's executable inode is in xh_fc_reader_exes. Fails OPEN when
   the exe cannot be read (userspace then classifies the reader itself). */
static __always_inline int xh_fc_reader_allowed(void) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (!task) return 1;
    struct mm_struct *mm = BPF_CORE_READ(task, mm);
    struct file *ef = mm ? BPF_CORE_READ(mm, exe_file) : NULL;
    struct inode *ei = ef ? BPF_CORE_READ(ef, f_inode) : NULL;
    struct super_block *esb = ei ? BPF_CORE_READ(ei, i_sb) : NULL;
    if (!esb) return 1;
    struct xh_fc_key rk = {};
    rk.ino = BPF_CORE_READ(ei, i_ino);
    rk.dev = BPF_CORE_READ(esb, s_dev);
    return bpf_map_lookup_elem(&xh_fc_reader_exes, &rk) != NULL;
}

SEC("fentry/security_file_open")
int BPF_PROG(xh_fc_file_open, struct file *file) {
    __u32 zero = 0;
    struct xh_fc_cfg_t *cfg = bpf_map_lookup_elem(&xh_fc_cfg, &zero);
    if (!cfg || !cfg->enabled) return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode) return 0;
    umode_t mode = BPF_CORE_READ(inode, i_mode);
    if ((mode & 0170000) != 0100000) return 0;      /* regular files only */
    struct super_block *sb = BPF_CORE_READ(inode, i_sb);
    if (!sb || xh_fc_pseudo_fs(sb)) return 0;
    if (xh_is_self()) return 0;
    struct xh_fc_key key = {};
    key.ino = BPF_CORE_READ(inode, i_ino);
    key.dev = BPF_CORE_READ(sb, s_dev);
    __u32 gen = BPF_CORE_READ(inode, i_generation);
    __u32 fmode = BPF_CORE_READ(file, f_mode);
    __u64 now = bpf_ktime_get_boot_ns();

    if (fmode & 0x2 /* FMODE_WRITE */) {
        xh_fc_stat(XH_FC_S_WRITES_SEEN);
        struct task_struct *task = (struct task_struct *)bpf_get_current_task();
        struct xh_fc_val nv = {};
        int oprot = 0;
        struct xh_fc_val *old = xh_fc_lookup(&key, &oprot);
        __u32 pid, pidns; __u64 start, cg;
        xh_fc_identity(task, &pid, &start, &pidns, &cg);
        if (old && old->gen == gen) {
            if (old->writer_pid == pid && old->writer_start == start && !(old->flags & XH_FC_F_WRITER_UNKNOWN)) {
                old->last_write_ns = now;                  /* same writer: cheap in-place refresh */
                xh_fc_stat(XH_FC_S_UPDATES);
                xh_fc_emit_write(&key, old, XH_FC_OP_WRITE, now);
                return 0;
            }
            nv = *old;
            nv.flags |= XH_FC_F_MULTI_WRITER;
            nv.flags &= ~XH_FC_F_WRITER_UNKNOWN;
            nv.class_idx = old->class_idx;
        } else {
            __u32 cls = XH_FC_CLASS_UNKNOWN;
            int inclass = xh_fc_class_of(BPF_CORE_READ(file, f_path.dentry), key.dev, &cls);
            int exec_bit = (mode & 0111) != 0;
            if (!inclass && !exec_bit) { xh_fc_stat(XH_FC_S_CLASS_MISS); return 0; }
            nv.first_write_ns = now;
            nv.gen = gen;
            nv.class_idx = cls;
            if (exec_bit) {
                nv.flags |= XH_FC_F_EXEC_AT_WRITE;      /* the file already carried an exec bit when opened for write */
                if (!inclass) xh_fc_stat(XH_FC_S_EXEC_AT_WRITE);
            } else {
                /* plain class write: per-writer insert budget (a flooder cannot
                   evict the table by itself) */
                int first = 0;
                if (!xh_fc_budget_take(pid, start, now, 0, &first)) {
                    xh_fc_stat(XH_FC_S_FLOOD_DROPPED);
                    if (first) xh_fc_emit_flood(now);
                    return 0;
                }
            }
        }
        if (BPF_CORE_READ(inode, i_size) > 0) { nv.flags |= XH_FC_F_REWRITTEN; xh_fc_stat(XH_FC_S_REWRITTEN); }
        nv.last_write_ns = now;
        nv.writer_pid = pid; nv.writer_start = start; nv.writer_pidns = pidns; nv.writer_cgroup = cg;
        if (xh_fc_store(&key, &nv, oprot, old != NULL && !oprot, 1, pid, start, now)) return 0;
        xh_fc_stat(XH_FC_S_INSERTS);
        __u32 ci = nv.class_idx;
        if (ci < 16) {
            __u64 *cw = bpf_map_lookup_elem(&xh_fc_class_writes, &ci);
            if (cw) *cw += 1;
        }
        xh_fc_emit_write(&key, &nv, XH_FC_OP_WRITE, now);
        return 0;
    }

    /* non-write open: exec-open (script/binary) or a read */
    struct xh_fc_val *v = xh_fc_valid(&key, gen, now);
    if (!v) return 0;
    __u32 fflags = BPF_CORE_READ(file, f_flags);
    __u32 op = ((fmode & 0x20) || (fflags & 0x20)) ? XH_FC_OP_EXEC_OPEN : XH_FC_OP_READ_OPEN; /* FMODE_EXEC / __FMODE_EXEC */
    if (op == XH_FC_OP_READ_OPEN && cfg->reader_filter && !xh_fc_reader_allowed()) {
        /* ring pressure: a read by something that is not a canonical
           interpreter/copier (decided by its exe INODE, never its comm) */
        xh_fc_stat(XH_FC_S_READ_PREFILTERED);
        return 0;
    }
    struct xh_fc_hit_evt *e = xh_fc_hit_begin(&key, v, op, now);
    if (!e) return 0;
    bpf_d_path(&file->f_path, e->path, sizeof(e->path));
    bpf_ringbuf_submit(e, 0);
    xh_fc_stat(XH_FC_S_HITS);
    return 0;
}

#define XH_PROT_EXEC 0x4
SEC("fentry/security_mmap_file")
int BPF_PROG(xh_fc_mmap_file, struct file *file, unsigned long prot, unsigned long flags) {
    if (!file || !(prot & XH_PROT_EXEC)) return 0;
    __u32 zero = 0;
    struct xh_fc_cfg_t *cfg = bpf_map_lookup_elem(&xh_fc_cfg, &zero);
    if (!cfg || !cfg->enabled) return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode) return 0;
    struct super_block *sb = BPF_CORE_READ(inode, i_sb);
    if (!sb) return 0;
    struct xh_fc_key key = {};
    key.ino = BPF_CORE_READ(inode, i_ino);
    key.dev = BPF_CORE_READ(sb, s_dev);
    __u64 now = bpf_ktime_get_boot_ns();
    struct xh_fc_val *v = xh_fc_valid(&key, BPF_CORE_READ(inode, i_generation), now);
    if (!v) return 0;
    if (xh_is_self()) return 0;
    struct xh_fc_hit_evt *e = xh_fc_hit_begin(&key, v, XH_FC_OP_MMAP_EXEC, now);
    if (!e) return 0;
    bpf_ringbuf_submit(e, 0);
    xh_fc_stat(XH_FC_S_HITS);
    xh_fc_stat(XH_FC_S_MMAP_EXEC_HITS);
    return 0;
}

SEC("fentry/security_path_chmod")
int BPF_PROG(xh_fc_path_chmod, const struct path *path, umode_t mode) {
    if (!(mode & 0111)) return 0;
    __u32 zero = 0;
    struct xh_fc_cfg_t *cfg = bpf_map_lookup_elem(&xh_fc_cfg, &zero);
    if (!cfg || !cfg->enabled) return 0;
    if (xh_is_self()) return 0;
    struct dentry *d = BPF_CORE_READ(path, dentry);
    if (!d) return 0;
    struct inode *inode = BPF_CORE_READ(d, d_inode);
    if (!inode) return 0;
    umode_t imode = BPF_CORE_READ(inode, i_mode);
    if ((imode & 0170000) != 0100000) return 0;
    struct super_block *sb = BPF_CORE_READ(inode, i_sb);
    if (!sb || xh_fc_pseudo_fs(sb)) return 0;
    xh_fc_stat(XH_FC_S_CHMOD_SEEN);
    struct xh_fc_key key = {};
    key.ino = BPF_CORE_READ(inode, i_ino);
    key.dev = BPF_CORE_READ(sb, s_dev);
    __u32 gen = BPF_CORE_READ(inode, i_generation);
    __u64 now = bpf_ktime_get_boot_ns();
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u32 pid, pidns; __u64 start, cg;
    xh_fc_identity(task, &pid, &start, &pidns, &cg);
    struct xh_fc_val nv = {};
    int oprot = 0;
    struct xh_fc_val *old = xh_fc_lookup(&key, &oprot);
    int want_prot = 1;
    if (old && old->gen == gen) {
        nv = *old;
        xh_fc_stat(XH_FC_S_CHMOD_UPGRADE);
    } else {
        /* chmod +x of a file nothing tracked (writer unknown): protected only
           when it lies under a class directory, so a package manager's thousands
           of chmods elsewhere cannot fill the protected map. */
        __u32 cls = XH_FC_CLASS_UNKNOWN;
        int inclass = xh_fc_class_of(d, key.dev, &cls);
        nv.first_write_ns = now;
        nv.last_write_ns = now;
        nv.gen = gen;
        nv.class_idx = cls;
        nv.flags |= XH_FC_F_WRITER_UNKNOWN;
        want_prot = inclass;
        xh_fc_stat(XH_FC_S_CHMOD_INSERT);
    }
    nv.flags |= XH_FC_F_CHMOD_X;
    nv.chmod_pid = pid; nv.chmod_start = start; nv.chmod_pidns = pidns;
    if (xh_fc_store(&key, &nv, oprot, old != NULL && !oprot, want_prot, pid, start, now)) return 0;
    xh_fc_emit_write(&key, &nv, XH_FC_OP_CHMOD, now);
    return 0;
}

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

/* xh_fd_sock_proto: the IP protocol (6 tcp, 17 udp) of the socket behind fd in
   the current task's fd table, or 0 (not a socket, closed fd, other protocol).
   Same guarded walk as fd_is_socket; file->private_data is the struct socket of
   a socket file. UDPTAG: connect() and bind() syscall tracepoints only have the
   fd, so this is how their records learn the transport. */
static __always_inline __u8 xh_fd_sock_proto(__s64 fd) {
    if (fd < 0) return 0;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (!task) return 0;
    struct files_struct *files = BPF_CORE_READ(task, files);
    if (!files) return 0;
    struct fdtable *fdt = BPF_CORE_READ(files, fdt);
    if (!fdt) return 0;
    unsigned int max_fds = BPF_CORE_READ(fdt, max_fds);
    if ((__u64)fd >= max_fds) return 0;
    struct file **fda = BPF_CORE_READ(fdt, fd);
    if (!fda) return 0;
    struct file *f = NULL;
    bpf_probe_read_kernel(&f, sizeof(f), &fda[fd]);
    if (!f) return 0;
    struct inode *ino = BPF_CORE_READ(f, f_inode);
    if (!ino) return 0;
    umode_t mode = BPF_CORE_READ(ino, i_mode);
    if ((mode & 0170000) != 0140000) return 0; /* S_IFSOCK */
    struct socket *sock = (struct socket *)BPF_CORE_READ(f, private_data);
    if (!sock) return 0;
    struct sock *sk = BPF_CORE_READ(sock, sk);
    if (!sk) return 0;
    __u16 p = BPF_CORE_READ(sk, sk_protocol);
    /* IPPROTO_MPTCP (262) is a TCP socket (Go 1.24+ listens with it by
       default, found on the VM: an MPTCP listener was left untagged). */
    if (p == 262) return 6;
    return (p == 6 || p == 17) ? (__u8)p : 0;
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
    xh_audit_session(task, &e->audit_loginuid, &e->audit_sessionid);

    /* P2b-G: is the executed image a recently written file? */
    e->exe_ino = 0;
    e->exe_dev = 0;
    e->written_hit = 0;
    {
        __u32 zero = 0;
        struct xh_fc_cfg_t *fcfg = bpf_map_lookup_elem(&xh_fc_cfg, &zero);
        if (fcfg && fcfg->enabled && task) {
            struct mm_struct *mm = BPF_CORE_READ(task, mm);
            struct file *ef = mm ? BPF_CORE_READ(mm, exe_file) : NULL;
            struct inode *ei = ef ? BPF_CORE_READ(ef, f_inode) : NULL;
            struct super_block *esb = ei ? BPF_CORE_READ(ei, i_sb) : NULL;
            if (esb) {
                struct xh_fc_key ek = {};
                ek.ino = BPF_CORE_READ(ei, i_ino);
                ek.dev = BPF_CORE_READ(esb, s_dev);
                e->exe_ino = ek.ino;
                e->exe_dev = ek.dev;
                if (xh_fc_valid(&ek, BPF_CORE_READ(ei, i_generation), bpf_ktime_get_boot_ns())) {
                    e->written_hit = 1;
                    xh_fc_stat(XH_FC_S_SPAWN_HIT);
                } else {
                    /* An exec of a file under a droppable class dir that is in
                       NEITHER map (written before start, evicted, entry expired,
                       insert dropped): the denominator of a "missed" metric. */
                    __u32 ecls = 0;
                    if (xh_fc_class_of(BPF_CORE_READ(ef, f_path.dentry), ek.dev, &ecls))
                        xh_fc_stat(XH_FC_S_EXECS_NOT_IN_MAP);
                }
            }
        }
    }

    /* argv from the new image's argument area. The pages were just filled by
       the exec itself, so the read is resident; a failed read leaves
       argv_len = 0 and userspace falls back to /proc (and says so). */
    e->argv_len = 0;
    e->argv_flags = 0;
    if (task) {
        struct mm_struct *amm = BPF_CORE_READ(task, mm);
        if (amm) {
            __u64 as = BPF_CORE_READ(amm, arg_start);
            __u64 ae = BPF_CORE_READ(amm, arg_end);
            if (ae > as) {
                __u64 span = ae - as;
                __u32 n = XH_ARGV_MAX;
                if (span > XH_ARGV_MAX) e->argv_flags = 1; else n = (__u32)span;
                if (n > XH_ARGV_MAX) n = XH_ARGV_MAX;
                if (n > 0 && bpf_probe_read_user(e->argv, n, (const void *)as) == 0)
                    e->argv_len = n;
            }
        }
    }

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

/* Fork visibility. raw_tp (not the classic tracepoint) because the classic
   sched_process_fork record carries only TIDs; the raw args give the child
   task_struct, needed to filter threads and read the child's own generation,
   PID namespace and cgroup (CLONE_INTO_CGROUP can place it elsewhere).
   Only new thread groups are emitted (CLONE_THREAD children are skipped).
   A per-CPU fixed-window guard bounds fork storms; suppressed events are
   counted in xh_reserve_stats[XH_STAT_FORK_RATE_LIMITED]. */
#define XH_FORK_MAX_PER_WINDOW_PER_CPU 4096
/* Loader-settable limit (read-only data, rewritten before load from
   sensors/ebpf Config.ForkRatePerCPU). 0 keeps the production default above;
   it exists so a disposable VM can lower it and prove the guard trips. */
const volatile __u32 xh_fork_limit_override = 0;
#define XH_FORK_WINDOW_NS 1000000000ULL
struct xh_fork_rl {
    __u64 window_start_ns;
    __u64 count;
};
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct xh_fork_rl);
} xh_fork_rl_map SEC(".maps");

/* Scoped mode: the limiter is PER WORKLOAD SLICE (a per-CPU hash keyed by the
   slice id), and only in-scope forks consume it, so a fork storm in one
   workload or any out-of-scope process cannot exhaust another workload's
   budget. A refused fork is charged to the slice (xh_scope_account). Host
   mode (slice 0) keeps the single per-CPU window. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, struct xh_fork_rl);
} xh_fork_rl_slice SEC(".maps");

static __always_inline int xh_fork_admit(__u64 slice) {
    __u32 zero = 0;
    struct xh_fork_rl *rl;
    if (slice) {
        rl = bpf_map_lookup_elem(&xh_fork_rl_slice, &slice);
        if (!rl) {
            struct xh_fork_rl fresh = { .window_start_ns = bpf_ktime_get_ns(), .count = 0 };
            bpf_map_update_elem(&xh_fork_rl_slice, &slice, &fresh, BPF_NOEXIST);
            rl = bpf_map_lookup_elem(&xh_fork_rl_slice, &slice);
        }
    } else {
        rl = bpf_map_lookup_elem(&xh_fork_rl_map, &zero);
    }
    if (!rl) return 1;
    __u64 now = bpf_ktime_get_ns();
    if (now - rl->window_start_ns >= XH_FORK_WINDOW_NS) {
        rl->window_start_ns = now;
        rl->count = 0;
    }
    __u32 limit = xh_fork_limit_override;
    if (!limit) limit = XH_FORK_MAX_PER_WINDOW_PER_CPU;
    if (rl->count >= limit) {
        __u32 idx = XH_STAT_FORK_RATE_LIMITED;
        __u64 *c = bpf_map_lookup_elem(&xh_reserve_stats, &idx);
        if (c) __sync_fetch_and_add(c, 1);
        xh_scope_account(slice, 1);
        return 0;
    }
    rl->count++;
    return 1;
}

SEC("raw_tp/sched_process_fork")
int raw_tp_proc_fork(struct bpf_raw_tracepoint_args *ctx) {
    if (xh_is_self()) return 0;
    struct task_struct *child = (struct task_struct *)ctx->args[1];
    if (!child) return 0;
    __u32 child_pid = BPF_CORE_READ(child, pid);
    __u32 child_tgid = BPF_CORE_READ(child, tgid);
    if (child_pid == 0 || child_pid != child_tgid) return 0; /* thread, not a process */
    /* Scope first: an out-of-scope fork neither consumes a budget nor is it counted. */
    __u64 slice = 0;
    if (!xh_in_scope(&slice)) return 0;
    if (!xh_fork_admit(slice)) return 0;
    struct xh_proc_fork_evt *e = xh_reserve_core(sizeof(*e), slice, 0, 1);
    if (!e) return 0;
    xh_fill_hdr(&e->hdr, XH_EV_PROC_FORK);
    e->child_pid = child_tgid;
    e->child_pid_ns_inum = xh_task_pidns_inum(child);
    e->child_start_boot_ns = BPF_CORE_READ(child, start_boottime);
    e->child_cgroup_id = BPF_CORE_READ(child, cgroups, dfl_cgrp, kn, id);
    e->real_ppid = 0;
    e->real_parent_pid_ns_inum = 0;
    e->real_parent_start_boot_ns = 0;
    xh_audit_session(child, &e->child_audit_loginuid, &e->child_audit_sessionid);
    struct task_struct *rp = BPF_CORE_READ(child, real_parent);
    if (rp) {
        e->real_ppid = BPF_CORE_READ(rp, tgid);
        struct task_struct *rl = BPF_CORE_READ(rp, group_leader);
        if (rl)
            e->real_parent_start_boot_ns = BPF_CORE_READ(rl, start_boottime);
        e->real_parent_pid_ns_inum = xh_task_pidns_inum(rp);
    }
    bpf_ringbuf_submit(e, 0);
    return 0;
}

/* Inbound accept attribution. kretprobe on inet_csk_accept:
   - runs in the accept()ing task's context, so the header names the server
     process (sock:inet_sock_set_state SYN_RECV->ESTABLISHED fires from the
     softirq that processes the final ACK, i.e. an arbitrary current task);
   - only the return value is read, so it is independent of the 6.8 vs 6.10+
     argument-list change (proto_accept_arg);
   - an absent symbol fails only this attach, never the whole object load
     (fexit would fail NewCollection on a kernel lacking the BTF target).
   Limit: kretprobe instances are finite; many threads blocked inside accept()
   at once can exhaust them and miss returns (kernel-side nmissed). */
SEC("kretprobe/inet_csk_accept")
int kretprobe_inet_csk_accept(struct pt_regs *ctx) {
    if (xh_is_self()) return 0;
    struct sock *sk = (struct sock *)PT_REGS_RC(ctx);
    if (!sk) return 0;
    __u16 family = 0;
    BPF_CORE_READ_INTO(&family, sk, __sk_common.skc_family);
    if (family != 2 && family != 10) return 0;
    __u16 proto = BPF_CORE_READ(sk, sk_protocol);
    if (proto != 6 /* IPPROTO_TCP */) return 0;

    struct xh_net_accept_evt *e = xh_reserve(sizeof(*e));
    if (!e) return 0;
    xh_fill_hdr(&e->hdr, XH_EV_NET_ACCEPT);
    e->family = family;
    xh_sock_addrs(sk, family, &e->daddr, &e->saddr);
    __u16 dport = 0;
    BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
    e->dport = bpf_ntohs(dport);
    BPF_CORE_READ_INTO(&e->sport, sk, __sk_common.skc_num);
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
    __builtin_memset(e->saddr, 0, sizeof(e->saddr));
    e->proto = xh_fd_sock_proto((__s64)ctx->args[0]);
    __builtin_memset(e->_pad, 0, sizeof(e->_pad));
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// kprobe on tcp_connect — fires *after* the kernel has bound a
// local port to the socket, so we can read sk->__sk_common.skc_num
// (host byte order) and emit a full 4-tuple. This complements the
// sys_enter_connect tracepoint above; both events carry kind=
// NET_CONNECT. NOTE: pkg/pipeline/connect_dedupe.go (pipeline.dedupe_connect,
// default on) recognises the second record of one connect() (same process
// generation + thread + dst) at the top of Handle and withholds it from rules
// and every other consumer; its src_port/local_ip reach the connstate row
// (rebind of the unbound sport==0 row). A lone record of either kind is still
// evaluated (tracepoint-only: failed/UDP connect; kprobe-only: lost tracepoint,
// TCP fast open).
// The kprobe variant has sport > 0; the tracepoint variant has sport == 0.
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
    xh_sock_addrs(sk, family, &e->daddr, &e->saddr);
    __u16 dport = 0;
    BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
    e->dport = bpf_ntohs(dport);

    __u16 sport_host = 0;
    BPF_CORE_READ_INTO(&sport_host, sk, __sk_common.skc_num);
    e->sport = sport_host; // already in host byte order
    e->proto = 6; /* tcp_connect is TCP by construction */
    __builtin_memset(e->_pad, 0, sizeof(e->_pad));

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
    /* bind(fd, uservaddr, addrlen): the port is the second u16 of both
       sockaddr_in and sockaddr_in6 (network byte order). Without it every
       bind was reported as port 0, so a server's learned listen item was
       "listen:tcp:0" and compiled to NO enforceable listen entry (an armed
       server then could not bind at all). A failed read keeps port 0, which
       userspace ignores, exactly as before. The family stays 0: this event
       carries the port only, no address. */
    {
        const void *uaddr = (const void *)ctx->args[1];
        __u64 alen = (__u64)ctx->args[2];
        __u16 sa[2] = {0, 0}; /* sa_family, sin_port */
        if (uaddr && alen >= 4 && bpf_probe_read_user(sa, sizeof(sa), uaddr) == 0 &&
            (sa[0] == 2 /* AF_INET */ || sa[0] == 10 /* AF_INET6 */))
            e->dport = bpf_ntohs(sa[1]);
    }
    __builtin_memset(e->daddr, 0, sizeof(e->daddr));
    __builtin_memset(e->saddr, 0, sizeof(e->saddr));
    e->proto = xh_fd_sock_proto((__s64)ctx->args[0]);
    __builtin_memset(e->_pad, 0, sizeof(e->_pad));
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
    /* Scope first: an out-of-scope process must not occupy the shared map; an
       insert failure is charged to the workload it belongs to. */
    __u64 slice = 0;
    if (!xh_scope_lookup(&slice)) return 0;
    __u64 tid = bpf_get_current_pid_tgid();
    struct xh_ssl_ctx c = {
        .buf_addr = (__u64)PT_REGS_PARM2(ctx),
        .num      = (__u64)PT_REGS_PARM3(ctx),
    };
    if (bpf_map_update_elem(&xh_ssl_ctx_map, &tid, &c, BPF_ANY) != 0)
        xh_scope_account(slice, 1);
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

    struct xh_sslread_evt *e = xh_reserve_lo(sizeof(*e));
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

struct xh_netbytes_ctx {
    __u64 sk;
    __u8 dir;
    __u8 quic;
    __u8 protocol;
    __u8 _pad[5];
    __u64 msg; /* struct msghdr * of the call (UDP peer recovery), 0 for TCP */
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key, __u64); /* pid_tgid */
    __type(value, struct xh_netbytes_ctx);
} xh_netbytes_ctx_map SEC(".maps");

/* Save call context at entry and emit only after a successful return. Failed
   or short writes therefore don't inflate byte totals. */
static __always_inline void xh_save_netbytes_ctx(struct sock *sk,
                                                  __u8 dir, __u8 quic,
                                                  __u8 protocol,
                                                  struct msghdr *msg) {
    if (xh_is_self() || !sk) return;
    /* Scope first: only a workload's own calls occupy the shared map, and an
       insert failure is charged to that workload (not just the global counter). */
    __u64 slice = 0;
    if (!xh_scope_lookup(&slice)) return;
    __u64 key = bpf_get_current_pid_tgid();
    struct xh_netbytes_ctx c = {
        .sk = (__u64)sk, .dir = dir, .quic = quic, .protocol = protocol,
        .msg = (__u64)msg,
    };
    if (bpf_map_update_elem(&xh_netbytes_ctx_map, &key, &c, BPF_ANY) != 0) {
        xh_scope_account(slice, 1);
        __u32 dropped = 1;
        __u64 *count = bpf_map_lookup_elem(&xh_reserve_stats, &dropped);
        if (count) __sync_fetch_and_add(count, 1);
    }
}

static __always_inline void xh_emit_net_bytes(struct sock *sk,
                                               __u32 size, __u8 dir,
                                               __u8 quic, __u8 protocol,
                                               struct msghdr *msg);
static __always_inline int xh_emit_net_bytes_now(struct sock *sk,
                                                  __u32 size, __u8 dir,
                                                  __u8 quic, __u8 protocol,
                                                  struct msghdr *msg);

static __always_inline void xh_emit_netbytes_return(struct pt_regs *ctx) {
    __u64 key = bpf_get_current_pid_tgid();
    struct xh_netbytes_ctx *saved = bpf_map_lookup_elem(&xh_netbytes_ctx_map, &key);
    if (!saved) return;
    struct xh_netbytes_ctx c = *saved;
    bpf_map_delete_elem(&xh_netbytes_ctx_map, &key);
    /* tcp/udp send/recvmsg return int: in a kretprobe the upper half of rax is
       not sign-extended, so a failed call (-EAGAIN = 0xfffffff5) reads as a
       ~4 GB success unless truncated to 32 bits first. */
    int actual = (int)PT_REGS_RC(ctx);
    if (actual <= 0) return;
    xh_emit_net_bytes((struct sock *)c.sk, (__u32)actual, c.dir,
                      c.quic, c.protocol, (struct msghdr *)c.msg);
}

/* Return-value event helper. Emit every successful positive return so byte
   accounting does not silently omit small writes/receives. Ring-buffer loss
   remains bounded and is surfaced through the normal telemetry-loss counter. */
/* ---- In-kernel flow byte aggregation (scoped telemetry plan, mechanism M3).
   One event per send/recv call was the largest event kind by far (2.1M in
   72 minutes on vps1) and each one says only "N more bytes on this flow".
   In scoped mode the bytes are accumulated per (socket, direction) in
   xh_flow_agg and reported as DELTAS: the first activity in a direction is
   emitted at once (consumers rely on "first receive"), later activity at most
   once per XH_FLOW_FLUSH_NS while the flow is busy, and the remainder when the
   socket closes. Every byte is in exactly one event, so the sum of the
   `bytes` field over a flow's events is exact; only the event COUNT changes.
   If a periodic report cannot be written the bytes are put back and go out
   with the next one. The report at close cannot be retried, so it is made at
   HIGH priority and on behalf of the flow's OWNER (the workload stored in the
   entry), not of whoever closes the socket: the closer may be a process
   outside every workload, and a full or half-full ring must not make a flow's
   last bytes vanish. If even that fails the bytes are counted in the owner's
   lost_bytes. Unconnected UDP (peer differs per datagram) is not aggregated.
   Host mode is unchanged: one event per call.

   The key is the socket pointer, which the kernel reuses, and two workloads
   can share one socket. So the entry also records WHO and WHAT the flow is
   (owner slice, family, ports, addresses, first sender's header). An update
   that does not match the entry (a reused socket address whose old entry
   was never closed, a reconnected UDP socket, a second workload on the
   socket) first reports the old entry's pending bytes as the OLD flow, then
   starts a new entry.

   Residual race (not fixable without per-flow locks): a send that has already
   looked its entry up while another CPU closes the socket adds to an entry
   that is being deleted, so at most that one call's bytes can be lost. */
#define XH_FLOW_FLUSH_NS    (10ULL * 1000000000ULL)
/* Byte trigger: a flow is reported as soon as this much is pending, so the
   kernel never holds back more than this on an idle connection. It used to be
   1 GiB: a burst then went unreported until the next write or the close, an
   unbounded delay for volume rules (an 82 MB burst on an open idle connection
   showed 4 KB on a real kernel, 2026-12-24). It also keeps a delta inside the
   u32 bytes field. */
#define XH_FLOW_FLUSH_BYTES (1ULL << 20)
/* One workload may hold at most this many xh_flow_agg entries (a quarter of
   the map): the rest of its sockets are reported per call (counted as
   flow_fallback), so a workload with a huge socket count cannot push every
   other workload onto the per-call path. */
#define XH_FLOW_PER_WORKLOAD 16384
struct xh_flow_key {
    __u64 sk;
    __u64 dir;
};
struct xh_flow_agg {
    __u64 pending;   /* bytes not yet reported */
    __u64 last_ns;   /* last report */
    __u64 slice;     /* owner workload (cage slice cgroup id) */
    __u8  quic;
    __u8  protocol;
    __u16 family;
    __u16 sport;     /* host order */
    __u16 dport;     /* host order */
    __u8  daddr[16];
    __u8  saddr[16];
    struct xh_event_hdr hdr; /* header of the flow's first send/recv */
};
_Static_assert(sizeof(struct xh_flow_agg) == 152, "xh_flow_agg layout (mirrored in tests/vm/scopehard)");
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, struct xh_flow_key);
    __type(value, struct xh_flow_agg);
} xh_flow_agg SEC(".maps");

static __always_inline int xh_scope_mode_on(void) {
    __u32 zero = 0;
    __u32 *mode = bpf_map_lookup_elem(&xh_scope_mode, &zero);
    return mode && *mode;
}

/* Reserve one entry of the workload's flow budget. 0 = over budget. */
static __always_inline int xh_flow_charge(__u64 slice) {
    struct xh_scope_acct *w = bpf_map_lookup_elem(&xh_scope_acct, &slice);
    if (!w)
        return 1;
    if (w->flows >= XH_FLOW_PER_WORKLOAD)
        return 0;
    __sync_fetch_and_add(&w->flows, 1);
    return 1;
}

static __always_inline void xh_flow_uncharge(__u64 slice) {
    struct xh_scope_acct *w = bpf_map_lookup_elem(&xh_scope_acct, &slice);
    if (w && w->flows)
        __sync_fetch_and_add(&w->flows, (__u32)-1); /* BPF has no fetch_sub */
}

static __always_inline void xh_flow_count_fallback(__u64 slice) {
    struct xh_scope_acct *w = bpf_map_lookup_elem(&xh_scope_acct, &slice);
    if (w)
        __sync_fetch_and_add(&w->flow_fallback, 1);
}

static __always_inline void xh_flow_count_lost_bytes(__u64 slice, __u64 bytes) {
    struct xh_scope_acct *w = bpf_map_lookup_elem(&xh_scope_acct, &slice);
    if (w)
        __sync_fetch_and_add(&w->lost_bytes, bytes);
}

/* Write one net_bytes event for flow entry `a` from the entry's own record of
   the flow (the live socket may belong to a newer flow, and the current task
   may be outside every workload). high: the report cannot be retried (close,
   stale entry): HIGH priority, never shed by the ring-half-full rule or the
   fairness budget, charged to the entry's owner. 1 = written. */
static __always_inline int xh_flow_report(struct xh_flow_agg *a, __u8 dir, __u32 bytes, int high) {
    struct xh_net_bytes_evt *e = xh_reserve_core(sizeof(*e), a->slice, !high, !high);
    if (!e)
        return 0;
    __u64 cur = 0;
    if (xh_scope_lookup(&cur) && cur == a->slice) {
        xh_fill_hdr(&e->hdr, XH_EV_NET_BYTES); /* same workload: the real reporter */
    } else {
        __builtin_memcpy(&e->hdr, &a->hdr, sizeof(e->hdr)); /* the flow's first sender */
        e->hdr.ts_ns = bpf_ktime_get_ns();
        e->hdr.event_boot_ns = bpf_ktime_get_boot_ns();
    }
    e->family = a->family;
    __builtin_memcpy(e->daddr, a->daddr, 16);
    __builtin_memcpy(e->saddr, a->saddr, 16);
    e->dport = a->dport;
    e->sport = a->sport;
    e->bytes = bytes;
    e->dir = dir;
    e->quic = a->quic;
    e->protocol = a->protocol;
    e->_pad = 0;
    bpf_ringbuf_submit(e, 0);
    return 1;
}

/* Take everything pending for entry a and report it. final: the flow is over
   (socket close, or the entry is stale): nothing can be retried, so what cannot
   be written is counted as lost bytes. Otherwise it is put back. The count is
   clamped to the u32 `bytes` field: the excess goes out in a second report, and
   anything beyond that (8 GiB held back, only possible if emission failed for
   a very long time) is kept pending, or counted as lost bytes when final. */
static __always_inline void xh_flow_drain(struct xh_flow_agg *a, __u8 dir, int final) {
    __u64 take = __sync_lock_test_and_set(&a->pending, 0);
    #pragma unroll
    for (int i = 0; i < 2 && take; i++) {
        __u64 chunk = take > 0xffffffffULL ? 0xffffffffULL : take;
        if (!xh_flow_report(a, dir, (__u32)chunk, final)) {
            if (final)
                xh_flow_count_lost_bytes(a->slice, take);
            else
                __sync_fetch_and_add(&a->pending, take); /* ring full: keep the bytes */
            return;
        }
        take -= chunk;
    }
    if (take) {
        if (final)
            xh_flow_count_lost_bytes(a->slice, take);
        else
            __sync_fetch_and_add(&a->pending, take);
    }
}

/* Close flush of (sk, dir): report what is pending and forget the flow. */
static __always_inline void xh_flow_flush(struct sock *sk, __u8 dir, int remove) {
    struct xh_flow_key k = { .sk = (__u64)sk, .dir = dir };
    struct xh_flow_agg *a = bpf_map_lookup_elem(&xh_flow_agg, &k);
    if (!a)
        return;
    xh_flow_drain(a, dir, remove);
    if (remove) {
        xh_flow_uncharge(a->slice);
        bpf_map_delete_elem(&xh_flow_agg, &k);
    }
}

static __always_inline int xh_flow_same(struct xh_flow_agg *a, __u64 slice, __u16 family,
                                        __u16 sport, __u16 dport, __u8 protocol) {
    return a->slice == slice && a->family == family && a->sport == sport &&
           a->dport == dport && a->protocol == protocol;
}

static __always_inline void xh_emit_net_bytes(struct sock *sk,
                                              __u32 size, __u8 dir,
                                              __u8 quic, __u8 protocol,
                                              struct msghdr *msg) {
    if (xh_is_self() || size == 0 || !sk)
        return;
    if (!xh_scope_mode_on()) {
        xh_emit_net_bytes_now(sk, size, dir, quic, protocol, msg);
        return;
    }
    __u64 slice = 0;
    if (!xh_scope_lookup(&slice))
        return; /* out of scope: no state, no event */
    __u16 family = 0, sport = 0, dport = 0;
    BPF_CORE_READ_INTO(&family, sk, __sk_common.skc_family);
    BPF_CORE_READ_INTO(&sport, sk, __sk_common.skc_num);
    BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
    dport = bpf_ntohs(dport);
    if (protocol == 17 && dport == 0) { /* unconnected UDP: peer is per datagram */
        xh_emit_net_bytes_now(sk, size, dir, quic, protocol, msg);
        return;
    }
    struct xh_flow_key k = { .sk = (__u64)sk, .dir = dir };
    __u64 now = bpf_ktime_get_ns();
    struct xh_flow_agg *a = bpf_map_lookup_elem(&xh_flow_agg, &k);
    if (a && !xh_flow_same(a, slice, family, sport, dport, protocol)) {
        /* Not the flow this entry was made for (reused socket address, a
           reconnected UDP socket, another workload on the same socket): the old
           flow's bytes go out as the OLD flow, charged to its owner. */
        xh_flow_drain(a, dir, 1);
        xh_flow_uncharge(a->slice);
        bpf_map_delete_elem(&xh_flow_agg, &k);
        a = 0;
    }
    if (!a) {
        /* First activity in this direction: report it now and start a window. */
        if (!xh_flow_charge(slice)) { /* this workload holds its share of the table */
            xh_flow_count_fallback(slice);
            xh_emit_net_bytes_now(sk, size, dir, quic, protocol, msg);
            return;
        }
        struct xh_flow_agg fresh = {};
        fresh.last_ns = now;
        fresh.slice = slice;
        fresh.quic = quic;
        fresh.protocol = protocol;
        fresh.family = family;
        fresh.sport = sport;
        fresh.dport = dport;
        if (family == 2 || family == 10)
            xh_sock_addrs(sk, family, &fresh.daddr, &fresh.saddr);
        xh_fill_hdr(&fresh.hdr, XH_EV_NET_BYTES);
        if (bpf_map_update_elem(&xh_flow_agg, &k, &fresh, BPF_NOEXIST) != 0) {
            xh_flow_uncharge(slice);
            a = bpf_map_lookup_elem(&xh_flow_agg, &k);
            if (!a) { /* table full: fall back to one event per call (exact) */
                xh_flow_count_fallback(slice);
                xh_emit_net_bytes_now(sk, size, dir, quic, protocol, msg);
                return;
            }
            /* lost a race with another thread on the same socket: aggregate */
        } else {
            if (!xh_emit_net_bytes_now(sk, size, dir, quic, protocol, msg)) {
                a = bpf_map_lookup_elem(&xh_flow_agg, &k);
                if (a)
                    __sync_fetch_and_add(&a->pending, size);
            }
            return;
        }
    }
    if (quic)
        a->quic = quic;
    __u64 pending = __sync_add_and_fetch(&a->pending, size);
    __u64 last = a->last_ns;
    if (now - last < XH_FLOW_FLUSH_NS && pending < XH_FLOW_FLUSH_BYTES)
        return;
    /* One thread wins the right to report this window. */
    if (__sync_val_compare_and_swap(&a->last_ns, last, now) != last)
        return;
    xh_flow_drain(a, dir, 0);
}

static __always_inline int xh_emit_net_bytes_now(struct sock *sk,
                                                 __u32 size, __u8 dir,
                                                 __u8 quic, __u8 protocol,
                                                 struct msghdr *msg) {
    if (xh_is_self()) return 0;
    if (size == 0) return 0;
    if (!sk) return 0;

    __u16 family = 0;
    BPF_CORE_READ_INTO(&family, sk, __sk_common.skc_family);
    if (family != 2 && family != 10) return 0;

    struct xh_net_bytes_evt *e =
        xh_reserve_lo(sizeof(*e));
    if (!e) return 0;
    xh_fill_hdr(&e->hdr, XH_EV_NET_BYTES);
    e->family = family;
    xh_sock_addrs(sk, family, &e->daddr, &e->saddr);
    __u16 dport = 0;
    BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
    dport = bpf_ntohs(dport);
    __u8 unconnected = 0;
    if (protocol == 17 && dport == 0 && xh_addr_empty(&e->daddr)) {
        unconnected = 1; /* no kernel peer: unconnected UDP, peer from msg_name */
        xh_udp_msg_peer(msg, family, &e->daddr, &dport);
        /* bit1: the process explicitly bound the local port (kernel
           SOCK_BINDPORT_LOCK = 8 in sk_userlocks; an autobound/ephemeral
           port leaves it clear): a server-style socket, so a first receive
           on it is not evidence the process connected out. */
        __u64 ul = BPF_CORE_READ_BITFIELD_PROBED(sk, sk_userlocks);
        if (ul & 8) unconnected |= 2;
    }
    e->dport = dport;
    __u16 sport_host = 0;
    BPF_CORE_READ_INTO(&sport_host, sk, __sk_common.skc_num);
    e->sport = sport_host;
    e->bytes = size;
    e->dir = dir;
    e->quic = quic; /* 1 = QUIC long-header confirmed (EO.5c) */
    e->protocol = protocol;
    e->_pad = unconnected; /* flags: bit0 = unconnected UDP, bit1 = local port explicitly bound */
    bpf_ringbuf_submit(e, 0);
    return 1;
}

static __always_inline int xh_iter_segs(struct msghdr *msg, __u64 *b0, __u64 *l0,
                                        __u64 *b1, __u64 *l1);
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

    /* The first segment of either iterator type (ITER_UBUF, or the first
       iovec of ITER_IOVEC: writev / sendmsg with 2+ segments). The old code
       read the ubuf union member for both, and for an iovec that member holds
       the KERNEL pointer to the iovec array, so the user read failed and an
       event with dlen=cap and zero bytes was emitted. */
    __u64 base = 0, seglen = 0, b1 = 0, l1 = 0;
    if (!xh_iter_segs(msg, &base, &seglen, &b1, &l1) || !base) return;

    __u32 cap = size;
    if (seglen < cap) cap = (__u32)seglen;
    if (cap > XH_DB_BUF_MAX) cap = XH_DB_BUF_MAX;
    if (cap == 0) return;

    /* Read BEFORE reserving: a failed read emits nothing (no event of zeros). */
    __u8 buf[XH_DB_BUF_MAX] = {};
    if (bpf_probe_read_user(buf, cap & 0xff, (void *)base) != 0)
        return;

    struct xh_dbquery_evt *e = xh_reserve(sizeof(*e));
    if (!e) return;
    xh_fill_hdr(&e->hdr, XH_EV_DB_QUERY);
    e->dport = dport;
    e->dlen = (__u16)cap;
    __builtin_memcpy(e->data, buf, sizeof(buf));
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
/* The FastCGI port set is CONFIGURABLE (sensors.fcgi.ports) and shared with the
   userspace pipeline: userspace populates xh_fcgi_ports at load; an empty map
   means no FastCGI capture at all (never a silent hard-coded default here). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __u16);
    __type(value, __u8);
} xh_fcgi_ports SEC(".maps");

static __always_inline int xh_is_fcgi_port(__u16 p) {
    return bpf_map_lookup_elem(&xh_fcgi_ports, &p) != NULL;
}

/* FastCGI framing counters (per-CPU, summed by userspace). Refusals are counted,
   never guessed. */
enum {
    XH_FCGI_ST_CONTENT_SKIP = 0,   // recvs consumed as record content/padding (never parsed as headers)
    XH_FCGI_ST_LOOKALIKE    = 1,   // ...of which began like a BEGIN_REQUEST header (forged / coincidental)
    XH_FCGI_ST_DESYNC       = 2,   // framing lost (spanning recv, invalid header): nothing parsed until END/close/new socket
    XH_FCGI_ST_DESYNC_SKIP  = 3,   // recvs ignored while desynced
    XH_FCGI_ST_BEGIN_REFUSED= 4,   // BEGIN-shaped header refused (not a valid framed 8-byte body)
    XH_FCGI_ST_END_REFUSED  = 5,   // send tail looked like END_REQUEST but was not at a record boundary
    XH_FCGI_ST_PARAMS_TRUNC = 6,   // PARAMS capture shorter than the record content
    XH_FCGI_ST_FRAME_ADMIT  = 7,   // frame-state map admission failed
    XH_FCGI_ST_UNIX_SERVER_RECV = 8,  // recvs on a worker socket whose listener is in the unix allow set
    XH_FCGI_ST_UNIX_CLIENT_CAP  = 9,  // client BEGIN+PARAMS captures emitted
    XH_FCGI_ST_UNIX_CLIENT_REF  = 10, // gated client writes that did not frame as BEGIN+PARAMS
    XH_FCGI_ST_MAX          = 11,
};
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, XH_FCGI_ST_MAX);
    __type(key, __u32);
    __type(value, __u64);
} xh_fcgi_stats SEC(".maps");

static __always_inline void xh_fcgi_count(__u32 idx) {
    __u64 *c = bpf_map_lookup_elem(&xh_fcgi_stats, &idx);
    if (c) (*c)++;
}

struct xh_fcgi_ctx {
    __u64 buf_addr;   // destination user buffer (msg_iter first iovec base)
    __u64 sk;         // the socket (framing state is per thread+socket)
    __u64 peer;       // unix only: opaque peer socket id
    __u64 ino;        // unix only: listener socket-file inode
    __u32 dev;        // unix only: s_dev of that inode's superblock
    __u8  is_unix;
    __u8  _pad[3];
    __u64 gen;        // unix only: inode number of the socket itself (generation of a reused sock pointer)
};

/* Per-thread request-stream FRAMING state (recv side). Server-side FastCGI
   reads are framed by record headers [ver=1][type][id:2][clen:2][pad][rsv]; a
   record's content+padding bytes are CONTENT and are never parsed as headers
   (an attacker-controlled POST body can therefore never forge BEGIN_REQUEST).
   A BEGIN is peeked only when a full 8-byte header was consumed AT a record
   boundary. LRU-bounded; reset on a new socket, on a validated END_REQUEST
   write, on EOF and on tcp_close. */
struct xh_fcgi_frame {
    __u64 sk;
    __u32 remaining;   // content+padding bytes of the current record not yet read
    __u32 clen;        // content length of the current PARAMS record
    __u8  hbuf[8];     // partially read header
    __u8  hhave;
    __u8  want_cap;    // next content recv of the current record is PARAMS: capture
    __u8  desync;
    __u8  is_unix;     // P2b-F: AF_UNIX server socket (emit XH_EV_FCGI_UNIX)
    __u64 peer;
    __u64 ino;
    __u64 gen;
    __u32 dev;
    __u32 pad2;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, __u64);                 // pid_tgid
    __type(value, struct xh_fcgi_frame);
} xh_fcgi_frame_map SEC(".maps");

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
    /* Server side only: the worker's LOCAL port is the FastCGI port. A recv on a
       socket the worker opened toward a remote port 9000-9003 is a response from
       a peer the worker chose to contact, never a request boundary (P2b-E: a
       compromised app could otherwise feed itself forged PARAMS). */
    if (!xh_is_fcgi_port(sport)) return;
    (void)dport;

    void *base = (void *)BPF_CORE_READ(msg, msg_iter.__ubuf_iovec.iov_base);
    if (!base) return; // multi-segment ITER_IOVEC or unknown layout — skip

    __u64 key = bpf_get_current_pid_tgid();
    struct xh_fcgi_ctx c = { .buf_addr = (__u64)base, .sk = (__u64)sk };
    bpf_map_update_elem(&xh_fcgi_ctx_map, &key, &c, BPF_ANY);
}

/* xh_emit_fcgi_ctl — emit one request-boundary marker (P2b-E). */
static __always_inline void xh_emit_fcgi_ctl(__u8 rec_type, __u8 dir, __u16 request_id,
                                             __u8 flags, __u8 have_flags) {
    struct xh_fcgi_ctl_evt *e = xh_reserve(sizeof(*e));
    if (!e) return;
    xh_fill_hdr(&e->hdr, XH_EV_FCGI_CTL);
    e->rec_type = rec_type;
    e->dir = dir;
    e->request_id = request_id;
    e->flags = flags;
    e->have_flags = have_flags;
    e->pad = 0;
    bpf_ringbuf_submit(e, 0);
}

/* xh_fcgi_capture_end — at tcp_sendmsg entry, if the worker (local port in the
   FastCGI set) writes a buffer that ENDS with an FCGI_END_REQUEST record
   (version 1, type 3, contentLength 8, no padding), emit an end marker — but
   only when that record sits at a RECORD BOUNDARY of the response stream: the
   write is walked from its start record by record (STDOUT/STDERR only, at most
   16 records, lengths taken from the headers) and must land exactly 16 bytes
   before the end. Bytes inside a STDOUT record (attacker-influenced response
   content) are skipped by length and so can never be taken for END_REQUEST. A
   write that begins mid-record, holds more than 16 records, or whose walk does
   not land on the tail is REFUSED and counted (XH_FCGI_ST_END_REFUSED): the
   request then closes on the socket close / next BEGIN instead. Residual: a
   response write that starts inside a record (a huge STDOUT record split over
   several writes) is not recognised. A validated END also resets the recv-side
   framing for this thread (the request is over; the next recv is a fresh
   BEGIN). Single ITER_UBUF segment only (multi-iovec writes are skipped). */
static __always_inline void xh_fcgi_end_body(struct sock *sk, void *base, __u32 size);
static __always_inline void xh_fcgi_capture_end(struct sock *sk, struct msghdr *msg,
                                                __u32 size) {
    if (size < 16 || xh_is_self() || !sk || !msg) return;
    __u16 family = 0;
    BPF_CORE_READ_INTO(&family, sk, __sk_common.skc_family);
    if (family != 2 && family != 10) return;
    __u16 sport = 0;
    BPF_CORE_READ_INTO(&sport, sk, __sk_common.skc_num);
    if (!xh_is_fcgi_port(sport)) return;
    void *base = (void *)BPF_CORE_READ(msg, msg_iter.__ubuf_iovec.iov_base);
    if (!base) return;
    xh_fcgi_end_body(sk, base, size);
}

static __always_inline void xh_fcgi_end_body(struct sock *sk, void *base, __u32 size) {
    __u8 t[8] = {};
    if (bpf_probe_read_user(t, sizeof(t), (void *)((__u8 *)base + size - 16)) != 0) return;
    if (t[0] != 1 || t[1] != 3 || t[4] != 0 || t[5] != 8 || t[6] != 0) return;

    __u32 tail = size - 16;
    __u32 off = 0;
    int ok = 0;
#pragma unroll
    for (int i = 0; i < 17; i++) {
        if (off == tail) { ok = 1; break; }
        if (off > tail || off + 8 > size) break;
        __u8 h[8] = {};
        if (bpf_probe_read_user(h, sizeof(h), (void *)((__u8 *)base + off)) != 0) break;
        if (h[0] != 1 || (h[1] != 6 && h[1] != 7)) break;
        off += 8 + (((__u32)h[4] << 8) | (__u32)h[5]) + (__u32)h[6];
    }
    if (!ok) {
        xh_fcgi_count(XH_FCGI_ST_END_REFUSED);
        return;
    }
    __u64 key = bpf_get_current_pid_tgid();
    struct xh_fcgi_frame *f = bpf_map_lookup_elem(&xh_fcgi_frame_map, &key);
    if (f && f->sk == (__u64)sk) bpf_map_delete_elem(&xh_fcgi_frame_map, &key);
    xh_emit_fcgi_ctl(3, 1, ((__u16)t[2] << 8) | (__u16)t[3], 0, 0);
}

/* xh_fcgi_emit_params — emit the captured PARAMS content (first `cap` bytes of
   the user buffer at `src`). buf_len bit 31 flags that the record content was
   longer than what could be captured (params_truncated). */
static __always_inline void xh_fcgi_emit_params_unix(struct xh_fcgi_frame *f, void *src, __u64 cap, __u64 clen);
static __always_inline void xh_fcgi_emit_params(struct xh_fcgi_frame *f, void *src, __u64 cap, __u64 clen) {
    if (cap == 0) return;
    if (f && f->is_unix) { xh_fcgi_emit_params_unix(f, src, cap, clen); return; }
    if (cap > XH_FCGI_BUF_MAX) cap = XH_FCGI_BUF_MAX;
    /* rd in [1, XH_FCGI_BUF_MAX]: the mask form keeps the verifier's bound
       through the stack spill of cap. */
    __u64 rd = ((cap - 1) & (XH_FCGI_BUF_MAX - 1)) + 1;
    struct xh_fcgi_evt *e = xh_reserve(sizeof(*e));
    if (!e) return;
    xh_fill_hdr(&e->hdr, XH_EV_FCGI_REQUEST);
    e->buf_len = (__u32)rd;
    if (clen > rd) {
        e->buf_len |= 0x80000000u;
        xh_fcgi_count(XH_FCGI_ST_PARAMS_TRUNC);
    }
    __builtin_memset(e->buf, 0, sizeof(e->buf));
    bpf_probe_read_user(e->buf, rd, src);
    bpf_ringbuf_submit(e, 0);
}

/* xh_fcgi_recv_return — the framing state machine (see struct xh_fcgi_frame). */
static __always_inline void xh_fcgi_recv_return(__u64 key, const struct xh_fcgi_ctx *c, int ret) {
    __u64 sk = c->sk, base = c->buf_addr;
    struct xh_fcgi_frame *f = bpf_map_lookup_elem(&xh_fcgi_frame_map, &key);
    if (ret == 0) { // EOF: the stream is over
        if (f) bpf_map_delete_elem(&xh_fcgi_frame_map, &key);
        return;
    }
    if (ret < 0) return; // EAGAIN etc.: nothing was consumed, framing unchanged
    /* The framing state is only ever picked up for the SAME connection: the
       socket pointer alone is not an identity (slab reuse hands a closed
       socket's address to the next connection), so the peer pointer, the
       listener inode/device and the socket's own inode number must match too;
       any difference starts a fresh state. */
    if (!f || f->sk != sk || f->peer != c->peer || f->ino != c->ino || f->dev != c->dev ||
        f->gen != c->gen || f->is_unix != c->is_unix) {
        struct xh_fcgi_frame z = {};
        z.sk = sk;
        z.is_unix = c->is_unix;
        z.peer = c->peer;
        z.ino = c->ino;
        z.dev = c->dev;
        z.gen = c->gen;
        if (bpf_map_update_elem(&xh_fcgi_frame_map, &key, &z, BPF_ANY) != 0) {
            xh_fcgi_count(XH_FCGI_ST_FRAME_ADMIT);
            return;
        }
        f = bpf_map_lookup_elem(&xh_fcgi_frame_map, &key);
        if (!f) return;
    }
    if (f->desync) { xh_fcgi_count(XH_FCGI_ST_DESYNC_SKIP); return; }

    __u32 n = (__u32)ret;
    if (f->remaining > 0) {
        /* Inside a record's content/padding: never parse. */
        if (n > f->remaining) { // spans into the next header: cannot frame
            f->desync = 1; f->remaining = 0; f->want_cap = 0;
            xh_fcgi_count(XH_FCGI_ST_DESYNC);
            return;
        }
        xh_fcgi_count(XH_FCGI_ST_CONTENT_SKIP);
        __u8 h[8] = {};
        if (n >= 6 && bpf_probe_read_user(h, sizeof(h), (void *)base) == 0 &&
            h[0] == 1 && h[1] == 1 && h[4] == 0 && h[5] == 8)
            xh_fcgi_count(XH_FCGI_ST_LOOKALIKE);
        if (f->want_cap) {
            f->want_cap = 0;
            xh_fcgi_emit_params(f, (void *)base, n, f->clen);
        }
        f->remaining -= n;
        return;
    }

    /* At a record boundary: accumulate the 8-byte header (it may arrive short). */
    __u32 need = 8 - (__u32)f->hhave;
    __u32 take = n < need ? n : need;
#pragma unroll
    for (int i = 0; i < 8; i++) {
        if ((__u32)i >= take) break;
        __u8 b = 0;
        if (bpf_probe_read_user(&b, 1, (void *)(base + i)) != 0) { f->desync = 1; return; }
        f->hbuf[((__u32)f->hhave + i) & 7] = b;
    }
    f->hhave += (__u8)take;
    if (f->hhave < 8) return; // partial header; still at the boundary
    f->hhave = 0;

    __u8 ver = f->hbuf[0], typ = f->hbuf[1], rsv = f->hbuf[7];
    if (ver != 1 || typ == 0 || typ > 11 || rsv != 0) { // not a record header: framing unknown
        f->desync = 1;
        xh_fcgi_count(XH_FCGI_ST_DESYNC);
        return;
    }
    __u32 clen = ((__u32)f->hbuf[4] << 8) | (__u32)f->hbuf[5];
    __u32 rec = clen + (__u32)f->hbuf[6];
    __u32 extra = n - take; // bytes of THIS recv after the header
    if (extra > rec) { // header + more than its record: cannot frame
        f->desync = 1;
        xh_fcgi_count(XH_FCGI_ST_DESYNC);
        return;
    }
    f->remaining = rec - extra;
    f->clen = clen;
    f->want_cap = 0;
    if (typ == 1) { // BEGIN_REQUEST: only a well-formed 8-byte body at a boundary counts
        if (clen != 8 || f->hbuf[6] != 0) { xh_fcgi_count(XH_FCGI_ST_BEGIN_REFUSED); return; }
        __u8 flags = 0, have = 0;
        if (extra >= 3 && bpf_probe_read_user(&flags, 1, (void *)(base + take + 2)) == 0) have = 1;
        xh_emit_fcgi_ctl(1, 0, ((__u16)f->hbuf[2] << 8) | (__u16)f->hbuf[3], flags, have);
    } else if (typ == 4 && clen > 0) { // PARAMS: capture the content recv
        if (extra > 0) xh_fcgi_emit_params(f, (void *)(base + take), extra, clen);
        else f->want_cap = 1;
    }
}

/* ------------------------------------------------------ L2.5 DNS capture
   PID-attributed DNS queries/answers (docs/LEARNING_AND_CAUSAL_ENGINE_REVIEW
   _2026-11-29.md §12, roadmap P2). Observe-only kprobes on the socket
   send/recv paths: they run in the sending/receiving task's own syscall
   context, so the event header names the process the bytes were delivered
   to (kernel identity: pid + start time + pid ns + cgroup). Nothing here can
   drop or alter a packet.

   Bounds: only peers on port 53; a recv is captured only on a socket that
   sent a DNS query in the last XH_DNS_SOCK_TTL_NS (xh_dns_socks); at most a
   512-byte prefix per recv and 2x256 bytes per query; a per-CPU rate guard;
   disabled unless userspace sets xh_dnscap_cfg_map. Header sanity only (QR
   bit on UDP): userspace (pkg/dnscapture) parses with dnsmessage and matches
   response to query by (process generation, socket, id, question, peer). */
#define XH_DNS_BUF  512
#define XH_DNS_QSEG 256
#define XH_DNS_SOCK_TTL_NS (30ULL * 1000000000ULL)
#define XH_DNS_DEFAULT_RATE 2048

struct xh_dns_evt {
    struct xh_event_hdr hdr;
    __u64 sock_id;          // struct sock address: correlation key only
    __u32 total_len;        // answer: recv return; query: send size
    __u16 local_port;       // host order (0 before autobind)
    __u16 peer_port;        // host order
    __u8  peer_addr[16];    // v4 at [12..16]
    __u8  family;           // 2 / 10; 0 = peer unknown
    __u8  proto;            // 6 / 17
    __u16 seg0_len;         // bytes at data[0..]
    __u16 seg1_len;         // query only: bytes at data[XH_DNS_QSEG..]
    __u16 _pad;
    __u8  data[XH_DNS_BUF];
};
_Static_assert(__builtin_offsetof(struct xh_dns_evt, data) == 88 + 40, "dns payload layout");
_Static_assert(sizeof(struct xh_dns_evt) == 88 + 40 + XH_DNS_BUF, "dns event size");

struct xh_dnscap_cfg {
    __u32 enabled;
    __u32 rate_per_cpu;     // events per second per CPU (0 = default)
};
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct xh_dnscap_cfg);
} xh_dnscap_cfg_map SEC(".maps");

/* sock address -> boot-ns of its last DNS query. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, __u64);
    __type(value, __u64);
} xh_dns_socks SEC(".maps");

struct xh_dns_recv {
    __u64 sk;
    __u64 msg;
    __u64 base;
    __u64 len;
    __u8  proto;
    __u8  _pad[7];
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u64);                 // pid_tgid
    __type(value, struct xh_dns_recv);
} xh_dns_recv_ctx SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct xh_fork_rl);
} xh_dns_rl_map SEC(".maps");

static __always_inline void xh_stat_inc(__u32 idx) {
    __u64 *c = bpf_map_lookup_elem(&xh_reserve_stats, &idx);
    if (c) __sync_fetch_and_add(c, 1);
}

static __always_inline int xh_dnscap_rate(__u32 *rate) {
    __u32 zero = 0;
    struct xh_dnscap_cfg *c = bpf_map_lookup_elem(&xh_dnscap_cfg_map, &zero);
    if (!c || !c->enabled) return 0;
    *rate = c->rate_per_cpu ? c->rate_per_cpu : XH_DNS_DEFAULT_RATE;
    return 1;
}

static __always_inline int xh_dns_admit(__u32 rate) {
    __u32 zero = 0;
    struct xh_fork_rl *rl = bpf_map_lookup_elem(&xh_dns_rl_map, &zero);
    if (!rl) return 1;
    __u64 now = bpf_ktime_get_ns();
    if (now - rl->window_start_ns >= XH_FORK_WINDOW_NS) {
        rl->window_start_ns = now;
        rl->count = 0;
    }
    if (rl->count >= rate) {
        xh_stat_inc(XH_STAT_DNS_RATE_LIMITED);
        return 0;
    }
    rl->count++;
    return 1;
}

/* First two user segments of an iov_iter (ITER_UBUF / ITER_IOVEC; enum values
   resolved by CO-RE). Kernel-buffer iterators (kvec/bvec) are skipped. */
static __always_inline int xh_iter_segs(struct msghdr *msg, __u64 *b0, __u64 *l0,
                                        __u64 *b1, __u64 *l1) {
    *b0 = 0; *l0 = 0; *b1 = 0; *l1 = 0;
    if (!msg) return 0;
    __u8 it = 0;
    BPF_CORE_READ_INTO(&it, msg, msg_iter.iter_type);
    __u64 off = 0;
    BPF_CORE_READ_INTO(&off, msg, msg_iter.iov_offset);
    if (bpf_core_enum_value_exists(enum iter_type, ITER_UBUF) &&
        it == bpf_core_enum_value(enum iter_type, ITER_UBUF)) {
        __u64 base = 0, count = 0;
        BPF_CORE_READ_INTO(&base, msg, msg_iter.__ubuf_iovec.iov_base);
        BPF_CORE_READ_INTO(&count, msg, msg_iter.count);
        if (!base) return 0;
        *b0 = base + off;
        *l0 = count;
        return 1;
    }
    if (it != bpf_core_enum_value(enum iter_type, ITER_IOVEC)) return 0;
    const struct iovec *iov = 0;
    BPF_CORE_READ_INTO(&iov, msg, msg_iter.__iov);
    if (!iov) return 0;
    __u64 nr = 0;
    BPF_CORE_READ_INTO(&nr, msg, msg_iter.nr_segs);
    struct iovec v = {};
    if (bpf_probe_read_kernel(&v, sizeof(v), iov) != 0) return 0;
    if (!v.iov_base || off > v.iov_len) return 0;
    *b0 = (__u64)v.iov_base + off;
    *l0 = v.iov_len - off;
    if (nr > 1) {
        struct iovec v1 = {};
        if (bpf_probe_read_kernel(&v1, sizeof(v1), iov + 1) == 0 && v1.iov_base) {
            *b1 = (__u64)v1.iov_base;
            *l1 = v1.iov_len;
        }
    }
    return 1;
}

/* ------------------------------------------------------ P2b-F FastCGI over AF_UNIX
   php-fpm on Ubuntu listens on /run/php/phpX.Y-fpm.sock. The SAME framing state
   machine (xh_fcgi_recv_return) runs on the worker's accepted AF_UNIX stream
   socket, gated by a userspace-populated allow set of LISTENER SOCKET-FILE
   INODES (xh_fcgi_unix_ids; BPF cannot glob, userspace resolves
   sensors.fcgi.unix_paths to inodes and refreshes the set). Identities:
     server socket  u->path = the listener's bound path (copied at connect), so
                    path.dentry->d_inode->i_ino is the listener inode;
     client socket  never bound: own path.dentry is NULL, its PEER (the server
                    socket) carries the listener inode.
   sk / peer pointers are OPAQUE ids (compared in userspace, never dereferenced);
   a connection is one {client.sk, client.peer} == {server.peer, server.sk}.
   Hooks: unix_stream_recvmsg / unix_stream_sendmsg (proto_ops of SOCK_STREAM
   AF_UNIX; every read/recv/readv/recvmsg/write/sendmsg/writev funnels there on
   6.8; SOCK_SEQPACKET/DGRAM FastCGI is not used by php-fpm/nginx). */
/* Allow set key: the listener's (device, inode). An inode number alone is only
   unique per filesystem, so the superblock's s_dev (kernel encoding,
   major<<20|minor) is part of the key. */
struct xh_unix_key {
    __u64 ino;
    __u32 dev;
    __u32 _pad;
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, struct xh_unix_key);
    __type(value, __u8);
} xh_fcgi_unix_ids SEC(".maps");

/* xh_fcgi_unix_enabled[0] is 1 iff userspace has at least one listener in the
   allow set. All three unix programs test it FIRST (before any CO-RE read or
   other map lookup), so on a host with no FastCGI-over-unix listener every
   dbus/systemd/docker.sock send/recv exits after one array lookup. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} xh_fcgi_unix_enabled SEC(".maps");

static __always_inline int xh_fcgi_unix_on(void) {
    __u32 zero = 0;
    __u32 *on = bpf_map_lookup_elem(&xh_fcgi_unix_enabled, &zero);
    return on && *on;
}

static __always_inline __u64 xh_unix_path_ino(struct sock *sk, __u32 *dev) {
    struct unix_sock *u = (struct unix_sock *)sk;
    struct dentry *d = BPF_CORE_READ(u, path.dentry);
    if (!d) return 0;
    struct inode *i = BPF_CORE_READ(d, d_inode);
    if (!i) return 0;
    if (dev) {
        struct super_block *sb = BPF_CORE_READ(i, i_sb);
        *dev = sb ? (__u32)BPF_CORE_READ(sb, s_dev) : 0;
    }
    return (__u64)BPF_CORE_READ(i, i_ino);
}

static __always_inline int xh_unix_ino_allowed(__u64 ino, __u32 dev) {
    if (ino == 0) return 0;
    struct xh_unix_key k = {};
    k.ino = ino;
    k.dev = dev;
    return bpf_map_lookup_elem(&xh_fcgi_unix_ids, &k) != NULL;
}

/* One emit path for both ends. cap <= XH_FCGI_BUF_MAX uses the 1128-byte record,
   larger captures (up to XH_FCGI_UNIX_BIG_MAX) the 2152-byte one. */
static __always_inline void xh_fcgi_unix_emit(__u8 side, __u64 sk, __u64 peer, __u64 ino, __u32 dev,
                                              __u64 clen, void *src, __u64 cap) {
    if (cap == 0) return;
    if (cap > XH_FCGI_UNIX_BIG_MAX) cap = XH_FCGI_UNIX_BIG_MAX;
    if (cap > XH_FCGI_BUF_MAX) {
        __u64 rd = ((cap - 1) & (XH_FCGI_UNIX_BIG_MAX - 1)) + 1;
        struct xh_fcgi_unix_big_evt *e = xh_reserve(sizeof(*e));
        if (!e) return;
        xh_fill_hdr(&e->hdr, XH_EV_FCGI_UNIX);
        e->sk = sk; e->peer = peer; e->ino = ino; e->dev = dev;
        e->side = side;
        e->_pad[0] = e->_pad[1] = e->_pad[2] = 0;
        e->clen = (__u32)clen;
        e->buf_len = (__u32)rd;
        if (clen > rd) e->buf_len |= 0x80000000u;
        /* clang will not lower a 2048-byte memset for BPF: zero in 8-byte words */
        __u64 *w = (__u64 *)e->buf;
#pragma unroll
        for (int i = 0; i < XH_FCGI_UNIX_BIG_MAX / 8; i++) { w[i] = 0; asm volatile("" ::: "memory"); } /* barrier: keep clang from re-forming a memset call */
        bpf_probe_read_user(e->buf, rd, src);
        bpf_ringbuf_submit(e, 0);
        return;
    }
    __u64 rd = ((cap - 1) & (XH_FCGI_BUF_MAX - 1)) + 1;
    struct xh_fcgi_unix_evt *e = xh_reserve(sizeof(*e));
    if (!e) return;
    xh_fill_hdr(&e->hdr, XH_EV_FCGI_UNIX);
    e->sk = sk; e->peer = peer; e->ino = ino; e->dev = dev;
    e->side = side;
    e->_pad[0] = e->_pad[1] = e->_pad[2] = 0;
    e->clen = (__u32)clen;
    e->buf_len = (__u32)rd;
    if (clen > rd) e->buf_len |= 0x80000000u;
    __builtin_memset(e->buf, 0, sizeof(e->buf));
    bpf_probe_read_user(e->buf, rd, src);
    bpf_ringbuf_submit(e, 0);
}

static __always_inline void xh_fcgi_emit_params_unix(struct xh_fcgi_frame *f, void *src, __u64 cap, __u64 clen) {
    if (cap == 0) return;
    if (clen > cap || clen > XH_FCGI_UNIX_BIG_MAX) xh_fcgi_count(XH_FCGI_ST_PARAMS_TRUNC);
    xh_fcgi_unix_emit(1, f->sk, f->peer, f->ino, f->dev, clen, src, cap);
}

/* unix_stream_recvmsg entry: a recv on the worker's accepted socket. */
static __always_inline void xh_fcgi_unix_stash(struct socket *sock, struct msghdr *msg) {
    if (!xh_fcgi_unix_on()) return;          // no FastCGI listener armed: nothing else runs
    if (xh_is_self() || !sock || !msg) return;
    struct sock *sk = BPF_CORE_READ(sock, sk);
    if (!sk) return;
    __u32 dev = 0;
    __u64 ino = xh_unix_path_ino(sk, &dev);
    if (!xh_unix_ino_allowed(ino, dev)) return;   // server side only: own path = listener's
    __u64 b0, l0, b1, l1;
    if (!xh_iter_segs(msg, &b0, &l0, &b1, &l1) || !b0) return;
    xh_fcgi_count(XH_FCGI_ST_UNIX_SERVER_RECV);
    __u64 key = bpf_get_current_pid_tgid();
    struct xh_fcgi_ctx c = {};
    c.buf_addr = b0; c.sk = (__u64)sk; c.ino = ino; c.dev = dev; c.is_unix = 1;
    c.peer = (__u64)BPF_CORE_READ((struct unix_sock *)sk, peer);
    c.gen = (__u64)BPF_CORE_READ(sock, file, f_inode, i_ino); // the socket's own inode: a reused sk pointer is a NEW socket
    bpf_map_update_elem(&xh_fcgi_ctx_map, &key, &c, BPF_ANY);
}

/* unix_stream_sendmsg entry. Server role (own path ino in the set): the
   worker's response write -> END_REQUEST detection (same validated walk as TCP).
   Client role (own path NULL, PEER's ino in the set): the head of the write must
   frame as BEGIN_REQUEST(id, clen 8) then a PARAMS record of the same id; emit
   that PARAMS content (nginx writes both in one buffer; a split write is
   refused and counted, never guessed). */
static __always_inline void xh_fcgi_unix_send(struct socket *sock, struct msghdr *msg, __u32 size) {
    if (!xh_fcgi_unix_on()) return;          // no FastCGI listener armed: nothing else runs
    if (xh_is_self() || !sock || !msg || size < 16) return;
    struct sock *sk = BPF_CORE_READ(sock, sk);
    if (!sk) return;
    __u32 dev = 0;
    __u64 own = xh_unix_path_ino(sk, &dev);
    __u64 b0, l0, b1, l1;
    if (own != 0) {
        if (!xh_unix_ino_allowed(own, dev)) return;
        if (!xh_iter_segs(msg, &b0, &l0, &b1, &l1) || !b0 || l0 < size) return;
        xh_fcgi_end_body(sk, (void *)b0, size);
        return;
    }
    struct sock *peer = BPF_CORE_READ((struct unix_sock *)sk, peer);
    if (!peer) return;
    __u32 pdev = 0;
    __u64 pino = xh_unix_path_ino(peer, &pdev);
    if (!xh_unix_ino_allowed(pino, pdev)) return;
    if (size < 32 || !xh_iter_segs(msg, &b0, &l0, &b1, &l1) || !b0 || l0 < 32) {
        xh_fcgi_count(XH_FCGI_ST_UNIX_CLIENT_REF);
        return;
    }
    __u8 h[24] = {};
    if (bpf_probe_read_user(h, sizeof(h), (void *)b0) != 0) return;
    /* BEGIN_REQUEST: ver 1, type 1, clen 8, no padding; then PARAMS: ver 1,
       type 4, SAME requestId, content > 0. */
    if (h[0] != 1 || h[1] != 1 || h[4] != 0 || h[5] != 8 || h[6] != 0 || h[7] != 0 ||
        h[16] != 1 || h[17] != 4 || h[18] != h[2] || h[19] != h[3] || h[23] != 0) {
        xh_fcgi_count(XH_FCGI_ST_UNIX_CLIENT_REF);
        return;
    }
    __u32 clen = ((__u32)h[20] << 8) | (__u32)h[21];
    if (clen == 0) { xh_fcgi_count(XH_FCGI_ST_UNIX_CLIENT_REF); return; }
    __u64 avail = l0 - 24;
    __u64 cap = clen < avail ? clen : avail;
    if (cap > XH_FCGI_UNIX_BIG_MAX) cap = XH_FCGI_UNIX_BIG_MAX;
    if (cap == 0) { xh_fcgi_count(XH_FCGI_ST_UNIX_CLIENT_REF); return; }
    xh_fcgi_unix_emit(0, (__u64)sk, (__u64)peer, pino, pdev, clen, (void *)(b0 + 24), cap);
    xh_fcgi_count(XH_FCGI_ST_UNIX_CLIENT_CAP);
}

/* Peer of a socket: the connected peer, else the kernel sockaddr in
   msg->msg_name (sendto/recvfrom). Returns the address family (2/10) or 0. */
static __always_inline __u8 xh_dns_peer(struct sock *sk, struct msghdr *msg,
                                        __u8 addr[16], __u16 *port) {
    __u16 family = 0, dport = 0;
    BPF_CORE_READ_INTO(&family, sk, __sk_common.skc_family);
    BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
    __builtin_memset(addr, 0, 16);
    if (dport != 0) {
        *port = bpf_ntohs(dport);
        if (family == 2) {
            __u32 a4 = 0;
            BPF_CORE_READ_INTO(&a4, sk, __sk_common.skc_daddr);
            __builtin_memcpy(addr + 12, &a4, 4);
            return 2;
        }
        if (family == 10) {
            BPF_CORE_READ_INTO(addr, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8);
            return 10;
        }
        return 0;
    }
    if (!msg) return 0;
    void *name = 0;
    BPF_CORE_READ_INTO(&name, msg, msg_name);
    if (!name) return 0;
    struct sockaddr_in6 sa = {};
    if (bpf_probe_read_kernel(&sa, sizeof(sa), name) != 0) return 0;
    *port = bpf_ntohs(sa.sin6_port); /* same offset in sockaddr_in */
    if (sa.sin6_family == 2) {
        __builtin_memcpy(addr + 12, (__u8 *)&sa + 4, 4);
        return 2;
    }
    if (sa.sin6_family == 10) {
        __builtin_memcpy(addr, &sa.sin6_addr, 16);
        return 10;
    }
    return 0;
}

static __always_inline void xh_dns_fill(struct xh_dns_evt *e, struct sock *sk, __u32 kind,
                                        __u8 family, __u8 addr[16], __u16 port,
                                        __u8 proto, __u32 total) {
    xh_fill_hdr(&e->hdr, kind);
    e->sock_id = (__u64)sk;
    e->total_len = total;
    __u16 lport = 0;
    BPF_CORE_READ_INTO(&lport, sk, __sk_common.skc_num);
    e->local_port = lport;
    e->peer_port = port;
    __builtin_memcpy(e->peer_addr, addr, 16);
    e->family = family;
    e->proto = proto;
    e->seg0_len = 0;
    e->seg1_len = 0;
    e->_pad = 0;
}

/* Query side (send-path kprobe entry): the user buffer already holds the
   query. Marks the socket as a DNS client socket for the recv side. */
static __noinline void xh_dns_capture_query(struct sock *sk, struct msghdr *msg,
                                            __u32 size, __u8 proto) {
    if (!sk || !msg) return;
    __u32 rate = 0;
    if (!xh_dnscap_rate(&rate) || xh_is_self()) return;
    __u8 addr[16];
    __u16 port = 0;
    __u8 family = xh_dns_peer(sk, msg, addr, &port);
    if (!family || port != 53) return;
    __u64 b0, l0, b1, l1;
    if (!xh_iter_segs(msg, &b0, &l0, &b1, &l1)) return;
    if (proto == 17) {
        __u8 h[4] = {};
        if (l0 < 12 || bpf_probe_read_user(h, sizeof(h), (void *)b0) != 0) return;
        if (h[2] & 0x80) return; /* QR set: not a query */
    }
    __u64 key = (__u64)sk, now = bpf_ktime_get_boot_ns();
    if (bpf_map_update_elem(&xh_dns_socks, &key, &now, BPF_ANY) != 0)
        xh_stat_inc(XH_STAT_DNS_ADMISSION);
    if (!xh_dns_admit(rate)) return;
    struct xh_dns_evt *e = xh_reserve(sizeof(*e));
    if (!e) return;
    xh_dns_fill(e, sk, XH_EV_DNS_QUERY, family, addr, port, proto, size);
    __u32 c0 = l0 > XH_DNS_QSEG ? XH_DNS_QSEG : (__u32)l0;
    if (c0 > XH_DNS_QSEG) c0 = XH_DNS_QSEG;
    if (bpf_probe_read_user(e->data, c0, (void *)b0) == 0)
        e->seg0_len = c0;
    if (b1 && l0 < size) {
        __u32 c1 = l1 > XH_DNS_QSEG ? XH_DNS_QSEG : (__u32)l1;
        if (c1 > XH_DNS_QSEG) c1 = XH_DNS_QSEG;
        if (bpf_probe_read_user(e->data + XH_DNS_QSEG, c1, (void *)b1) == 0)
            e->seg1_len = c1;
    }
    bpf_ringbuf_submit(e, 0);
}

/* Recv-path kprobe entry: stash the destination buffer for the return probe,
   only for sockets that recently sent a DNS query. */
static __always_inline void xh_dns_stash_recv(struct sock *sk, struct msghdr *msg, __u8 proto) {
    /* Capture disabled: nothing below may cost anything. */
    __u32 rate = 0;
    if (!xh_dnscap_rate(&rate)) return;
    __u64 dslice = 0;
    if (!xh_scope_lookup(&dslice)) return; /* scope first: out-of-scope tasks never occupy the map */
    /* A context still present for this thread means its kretprobe never ran
       (kretprobe maxactive exhausted / missed return). Drop it so the next
       return cannot consume a stale buffer, and count the loss. */
    __u64 tid = bpf_get_current_pid_tgid();
    if (bpf_map_lookup_elem(&xh_dns_recv_ctx, &tid)) {
        bpf_map_delete_elem(&xh_dns_recv_ctx, &tid);
        xh_stat_inc(XH_STAT_DNS_ADMISSION);
    }
    if (!sk || !msg) return;
    /* Cheapest filter first: a connected socket (every TCP socket) whose peer
       is not port 53 is never a DNS client socket. */
    __u16 dport = 0;
    BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
    if (dport != 0 && bpf_ntohs(dport) != 53) return;
    if (xh_is_self()) return;
    __u64 key = (__u64)sk;
    __u64 *last = bpf_map_lookup_elem(&xh_dns_socks, &key);
    if (!last) return;
    if (bpf_ktime_get_boot_ns() - *last > XH_DNS_SOCK_TTL_NS) return;
    struct xh_dns_recv r = { .sk = (__u64)sk, .msg = (__u64)msg, .proto = proto };
    __u64 b1, l1;
    if (!xh_iter_segs(msg, &r.base, &r.len, &b1, &l1)) return;
    if (bpf_map_update_elem(&xh_dns_recv_ctx, &tid, &r, BPF_ANY) != 0) {
        xh_stat_inc(XH_STAT_DNS_ADMISSION);
        xh_scope_account(dslice, 1);
    }
}

/* Recv-path return: copy what was actually delivered (≤512 bytes). */
static __noinline void xh_dns_recv_return(long ret_reg) {
    /* tcp/udp_recvmsg return int: the upper register half is undefined, so a
       negative errno (-EAGAIN...) would look like a huge positive value. */
    long ret = (int)ret_reg;
    __u32 rate = 0;
    if (!xh_dnscap_rate(&rate)) return;
    __u64 tid = bpf_get_current_pid_tgid();
    struct xh_dns_recv *c = bpf_map_lookup_elem(&xh_dns_recv_ctx, &tid);
    if (!c) return;
    struct xh_dns_recv r = *c;
    bpf_map_delete_elem(&xh_dns_recv_ctx, &tid);
    if (ret <= 0) return;
    if (ret > 0xffff) { /* not a DNS message: count, never silently skip */
        xh_stat_inc(XH_STAT_DNS_ADMISSION);
        return;
    }
    struct sock *sk = (struct sock *)r.sk;
    __u8 addr[16];
    __u16 port = 0;
    __u8 family = xh_dns_peer(sk, (struct msghdr *)r.msg, addr, &port);
    if (!family || port != 53) return;
    __u32 cap = (__u32)ret;
    if (cap > r.len) cap = (__u32)r.len;
    if (r.proto == 17) {
        __u8 h[4] = {};
        if (cap < 12 || bpf_probe_read_user(h, sizeof(h), (void *)r.base) != 0) return;
        if (!(h[2] & 0x80)) return; /* QR clear: not a response */
    }
    if (!xh_dns_admit(rate)) return;
    struct xh_dns_evt *e = xh_reserve(sizeof(*e));
    if (!e) return;
    xh_dns_fill(e, sk, XH_EV_DNS_ANSWER, family, addr, port, r.proto, (__u32)ret);
    if (cap > XH_DNS_BUF) cap = XH_DNS_BUF;
    if (bpf_probe_read_user(e->data, cap, (void *)r.base) == 0)
        e->seg0_len = cap;
    bpf_ringbuf_submit(e, 0);
}

SEC("kprobe/udpv6_sendmsg")
int kprobe_udpv6_sendmsg(struct pt_regs *ctx) {
    xh_save_netbytes_ctx((struct sock *)PT_REGS_PARM1(ctx), 0, 0, 17 /* UDP */, (struct msghdr *)PT_REGS_PARM2(ctx));
    xh_dns_capture_query((struct sock *)PT_REGS_PARM1(ctx), (struct msghdr *)PT_REGS_PARM2(ctx),
                         (__u32)PT_REGS_PARM3(ctx), 17);
    return 0;
}

SEC("kprobe/udpv6_recvmsg")
int kprobe_udpv6_recvmsg(struct pt_regs *ctx) {
    xh_save_netbytes_ctx((struct sock *)PT_REGS_PARM1(ctx), 1, 0, 17 /* UDP */, (struct msghdr *)PT_REGS_PARM2(ctx));
    xh_dns_stash_recv((struct sock *)PT_REGS_PARM1(ctx), (struct msghdr *)PT_REGS_PARM2(ctx), 17);
    return 0;
}

SEC("kretprobe/udpv6_recvmsg")
int kretprobe_udpv6_recvmsg(struct pt_regs *ctx) {
    xh_emit_netbytes_return(ctx);
    xh_dns_recv_return(PT_REGS_RC(ctx));
    return 0;
}

SEC("kretprobe/udpv6_sendmsg")
int kretprobe_udpv6_sendmsg(struct pt_regs *ctx) {
    xh_emit_netbytes_return(ctx);
    return 0;
}

SEC("kretprobe/tcp_recvmsg")
int kretprobe_tcp_recvmsg(struct pt_regs *ctx) {
    xh_emit_netbytes_return(ctx);
    xh_dns_recv_return(PT_REGS_RC(ctx));
    __u64 key = bpf_get_current_pid_tgid();
    struct xh_fcgi_ctx *c = bpf_map_lookup_elem(&xh_fcgi_ctx_map, &key);
    if (!c) return 0;
    struct xh_fcgi_ctx cc = *c;
    bpf_map_delete_elem(&xh_fcgi_ctx_map, &key);
    if (cc.is_unix) return 0; // a unix stash left by a skipped return must never frame a TCP recv

    xh_fcgi_recv_return(key, &cc, (int)PT_REGS_RC(ctx));
    return 0;
}

SEC("kprobe/tcp_sendmsg")
int kprobe_tcp_sendmsg(struct pt_regs *ctx) {
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    struct msghdr *msg = (struct msghdr *)PT_REGS_PARM2(ctx);
    __u32 size = (__u32)PT_REGS_PARM3(ctx);
    xh_save_netbytes_ctx(sk, 0 /* out */, 0, 6 /* TCP */, NULL);
    xh_maybe_capture_db(sk, msg, size);
    xh_fcgi_capture_end(sk, msg, size);
    xh_dns_capture_query(sk, msg, size, 6);
    return 0;
}

SEC("kprobe/unix_stream_recvmsg")
int kprobe_unix_stream_recvmsg(struct pt_regs *ctx) {
    xh_fcgi_unix_stash((struct socket *)PT_REGS_PARM1(ctx), (struct msghdr *)PT_REGS_PARM2(ctx));
    return 0;
}

SEC("kretprobe/unix_stream_recvmsg")
int kretprobe_unix_stream_recvmsg(struct pt_regs *ctx) {
    if (!xh_fcgi_unix_on()) return 0;        // no FastCGI listener armed: one array lookup, nothing else
    __u64 key = bpf_get_current_pid_tgid();
    struct xh_fcgi_ctx *c = bpf_map_lookup_elem(&xh_fcgi_ctx_map, &key);
    if (!c) return 0;
    struct xh_fcgi_ctx cc = *c;
    bpf_map_delete_elem(&xh_fcgi_ctx_map, &key);
    if (!cc.is_unix) return 0;
    xh_fcgi_recv_return(key, &cc, (int)PT_REGS_RC(ctx));
    return 0;
}

SEC("kprobe/unix_stream_sendmsg")
int kprobe_unix_stream_sendmsg(struct pt_regs *ctx) {
    xh_fcgi_unix_send((struct socket *)PT_REGS_PARM1(ctx), (struct msghdr *)PT_REGS_PARM2(ctx),
                      (__u32)PT_REGS_PARM3(ctx));
    return 0;
}

/* ---- A process of a registered workload moves a task to another cgroup.
   In scoped mode a process that leaves its cage slice becomes invisible to
   this sensor (and, if the slice is caged, unrestricted), so the move itself
   must be reported. An unprivileged workload cannot do this (the kernel
   refuses the write); a root one can. Emitted only when the MOVER is in
   scope: that covers a workload process moving itself or a child out.
   A move done by a process outside every workload (the service manager, an
   administrator) is not reported here. Userspace decides, from the target's
   resulting cgroup path, whether it left its slice. */
struct xh_cgroup_move_evt {
    struct xh_event_hdr hdr;
    __u64 src_slice_id;  /* cage slice of the mover */
    __u64 dst_cgroup_id; /* cgroup the task is being moved into */
    __u32 target_pid;    /* thread-group id of the task being moved */
    __u32 threadgroup;
};

/* The cage slice (xh_scope id) of an ARBITRARY task, 0 when it is in none.
   The task's default-hierarchy cgroup's ancestor at the slice level. Used by
   the move hook below, where the mover (current) can be outside every
   workload (root, or the service manager) while the task it moves is inside. */
static __always_inline __u64 xh_task_slice(struct task_struct *t) {
    if (!t)
        return 0;
    struct css_set *cs = BPF_CORE_READ(t, cgroups);
    if (!cs)
        return 0;
    struct cgroup *cg = BPF_CORE_READ(cs, dfl_cgrp);
    if (!cg || BPF_CORE_READ(cg, level) < XH_SCOPE_LEVEL)
        return 0;
    struct cgroup *anc = NULL;
    if (bpf_probe_read_kernel(&anc, sizeof(anc), &cg->ancestors[XH_SCOPE_LEVEL]) != 0 || !anc)
        return 0;
    __u64 id = BPF_CORE_READ(anc, kn, id);
    if (!id || !bpf_map_lookup_elem(&xh_scope, &id))
        return 0;
    return id;
}

SEC("kprobe/cgroup_attach_task")
int kp_cgroup_attach_task(struct pt_regs *ctx) {
    if (!xh_scope_mode_on())
        return 0;
    struct cgroup *dst = (struct cgroup *)PT_REGS_PARM1(ctx);
    struct task_struct *leader = (struct task_struct *)PT_REGS_PARM2(ctx);
    /* Reported when the MOVER is in scope (a workload process moving itself or
       a child) OR the MOVED task is: a mover outside every workload (root from
       a shell, a cron job) taking a workload process out of its slice is the
       same escape and was invisible when only the mover was judged. The task
       still sits in its source cgroup here (this runs before the move). */
    __u64 slice = 0;
    if (!xh_scope_lookup(&slice) || !slice) {
        slice = xh_task_slice(leader);
        if (!slice)
            return 0;
    }
    struct xh_cgroup_move_evt *e = xh_reserve_core(sizeof(*e), slice, 0, 1);
    if (!e)
        return 0;
    xh_fill_hdr(&e->hdr, XH_EV_CGROUP_MOVE);
    e->src_slice_id = slice;
    e->dst_cgroup_id = dst ? BPF_CORE_READ(dst, kn, id) : 0;
    e->target_pid = leader ? BPF_CORE_READ(leader, tgid) : 0;
    e->threadgroup = (__u32)PT_REGS_PARM3(ctx);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

/* The same report from the stable tracepoint cgroup:cgroup_attach_task: the
   FALLBACK the loader attaches only when the kprobe above cannot be (a static
   function: it can be inlined or renamed .isra/.constprop). It fires AFTER the
   move succeeded, so "is the mover in scope" is judged on where the mover is
   NOW: a process moving ITSELF out of its slice is already outside it and is
   not reported; moves of other tasks, of threads and inside the slice are. The
   loader counts that as degraded coverage. The tracepoint carries the
   destination id and the moved task's pid (a thread id for a cgroup.threads
   move) and no thread-group flag: threadgroup = 3. */
SEC("tp/cgroup/cgroup_attach_task")
int tp_cgroup_attach_task(struct trace_event_raw_cgroup_migrate *ctx) {
    if (!xh_scope_mode_on())
        return 0;
    __u64 slice = 0;
    if (!xh_scope_lookup(&slice) || !slice)
        return 0;
    struct xh_cgroup_move_evt *e = xh_reserve(sizeof(*e));
    if (!e)
        return 0;
    xh_fill_hdr(&e->hdr, XH_EV_CGROUP_MOVE);
    e->src_slice_id = slice;
    e->dst_cgroup_id = ctx->dst_id;
    e->target_pid = (__u32)ctx->pid;
    e->threadgroup = 3;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

/* A cage slice is put in scope AT CREATION. Userspace only refreshes xh_scope
   every couple of seconds, so a process started in a freshly created (or
   recreated) slice before the next refresh would be invisible: it would exec,
   connect and write with no event and no loss count. cgroup_mkdir fires before
   the new directory becomes visible (before kernfs_activate), so before any
   task can enter it. If the slice's path hashes to a registered workload name
   (xh_scope_names, filled by userspace) the new cgroup id goes straight into
   xh_scope, with its accounting entry. */
SEC("tp/cgroup/cgroup_mkdir")
int tp_cgroup_mkdir(struct trace_event_raw_cgroup *ctx) {
    if (ctx->level != XH_SCOPE_LEVEL || !xh_scope_mode_on())
        return 0;
    char path[XH_SLICE_PATH_MAX];
    unsigned int loc = ctx->__data_loc_path;
    const char *src = (const char *)((void *)ctx + (loc & 0xFFFF));
    long n = bpf_probe_read_kernel_str(path, sizeof(path), src);
    if (n <= 1 || n >= (long)sizeof(path))
        return 0; /* too long to be a registered slice name */
    __u64 h = 0xcbf29ce484222325ULL; /* FNV-1a 64, same as scope_linux.go */
    for (int i = 0; i < XH_SLICE_PATH_MAX - 1; i++) {
        if (i >= n - 1)
            break;
        h ^= (__u8)path[i];
        h *= 0x100000001b3ULL;
    }
    struct xh_scope_name *nm = bpf_map_lookup_elem(&xh_scope_names, &h);
    if (!nm)
        return 0;
    if (nm->len != (__u32)(n - 1))
        return 0;
    for (int i = 0; i < XH_SLICE_PATH_MAX - 1; i++) {
        if (i >= n - 1)
            break;
        if (path[i] != nm->path[i])
            return 0; /* same hash, different path: not the registered slice */
    }
    __u32 *idx = &nm->idx;
    __u64 id = ctx->id;
    struct xh_scope_acct fresh = {};
    if (bpf_map_update_elem(&xh_scope_acct, &id, &fresh, BPF_NOEXIST) != 0 &&
        !bpf_map_lookup_elem(&xh_scope_acct, &id))
        return 0;
    if (bpf_map_update_elem(&xh_scope, &id, idx, BPF_ANY) != 0)
        return 0;
    xh_scope_inc(2);
    return 0;
}

/* clone3(CLONE_INTO_CGROUP) starts a child DIRECTLY in another cgroup and
   never goes through cgroup_attach_task, so a root workload process could
   put its child outside the slice unreported. cgroup_post_fork runs in the
   parent once the child's cgroup is final; kargs->cgrp is the target. */
#define XH_CLONE_INTO_CGROUP 0x200000000ULL
SEC("kprobe/cgroup_post_fork")
int kp_cgroup_post_fork(struct pt_regs *ctx) {
    if (!xh_scope_mode_on())
        return 0;
    struct kernel_clone_args *kargs = (struct kernel_clone_args *)PT_REGS_PARM2(ctx);
    if (!kargs || !(BPF_CORE_READ(kargs, flags) & XH_CLONE_INTO_CGROUP))
        return 0;
    __u64 slice = 0;
    if (!xh_scope_lookup(&slice) || !slice)
        return 0;
    struct task_struct *child = (struct task_struct *)PT_REGS_PARM1(ctx);
    struct cgroup *dst = BPF_CORE_READ(kargs, cgrp);
    struct xh_cgroup_move_evt *e = xh_reserve(sizeof(*e));
    if (!e)
        return 0;
    xh_fill_hdr(&e->hdr, XH_EV_CGROUP_MOVE);
    e->src_slice_id = slice;
    e->dst_cgroup_id = dst ? BPF_CORE_READ(dst, kn, id) : 0;
    e->target_pid = child ? BPF_CORE_READ(child, tgid) : 0;
    e->threadgroup = 2; /* 2 = placed at fork (CLONE_INTO_CGROUP) */
    bpf_ringbuf_submit(e, 0);
    return 0;
}

/* ---- AF_UNIX connects of caged workloads (scoped mode only).
   The cage restricts a workload's own connect(2) to IP destinations; a unix
   socket to an UNCAGED local service (a relay, a docker.sock) is a way out the
   cage does not see. Hooked in the kernel at the LSM call sites, after the
   peer was looked up: security_unix_stream_connect (stream/seqpacket
   connect) and security_unix_may_send (datagram connect and each send). The
   path is the PEER's bound name, read from kernel memory: it cannot be raced
   by a thread rewriting the user's sockaddr, follows symlinks (a link to
   docker.sock reports docker.sock) and covers io_uring. An unbound peer
   (socketpair, unnamed) has no name and is not reported.
   Volume control, per workload: the same (slice, name) at most once per 5 s,
   and at most 64 reports per slice per 10 s, then the rest are counted in
   xh_unix_stats[1] and dropped (the first 64 distinct names already alert). */
struct xh_unix_evt {
    struct xh_event_hdr hdr;
    __u64 slice;  /* cage slice id of the connecting workload (resolved without /proc: the client may be gone) */
    __u32 len;    /* valid bytes of path (sun_path as bound; abstract names start with a NUL) */
    __u32 flavor; /* 0 = stream connect, 1 = datagram */
    char  path[108];
};

struct xh_uconn_key { __u64 slice; __u64 hash; };
/* n = reports in the window for ordinary names, hi = for LOOSE host-authority
   look-alikes (their own capped budget), over = ordinary reports refused,
   hi_over = loose look-alike reports refused (both cumulative; userspace
   reads them and alerts when they grow). A connect to an EXACT host-authority
   path (xh_unix_exact_hi) uses no budget at all. */
struct xh_unix_budget_val { __u64 window_start; __u64 n; __u64 hi; __u64 over; __u64 hi_over; };

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct xh_uconn_key);
    __type(value, __u64);
} xh_unix_seen SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 256);
    __type(key, __u64);
    __type(value, struct xh_unix_budget_val);
} xh_unix_budget SEC(".maps");

/* [0] reports emitted, [1] over the per-slice budget, [2] suppressed as repeats */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} xh_unix_stats SEC(".maps");

#define XH_UNIX_REPEAT_NS  5000000000ULL
#define XH_UNIX_BUDGET_WIN 10000000000ULL
#define XH_UNIX_BUDGET_MAX 64
/* Host-authority sockets (docker, containerd, the system bus, systemd private,
   ssh agent) have their OWN budget: decoy connects to many throwaway names
   exhaust the ordinary one and must not hide a later connect to docker.sock. */
#define XH_UNIX_HI_BUDGET_MAX 64

/* Compare the tail / head of the bound name with a literal. The name buffer is
   128 bytes and every index is masked, so the verifier sees a bounded access. */
#define XH_UNIX_SUFFIX(P, N, LIT) ({                                           \
    int _l = (int)sizeof(LIT) - 1;                                              \
    int _ok = (N) >= _l;                                                        \
    _Pragma("unroll")                                                           \
    for (int _i = 0; _i < _l; _i++)                                             \
        if (_ok && (P)[((N) - _l + _i) & 0x7f] != (LIT)[_i]) _ok = 0;           \
    _ok; })
#define XH_UNIX_PREFIX(P, N, LIT) ({                                           \
    int _l = (int)sizeof(LIT) - 1;                                              \
    int _ok = (N) >= _l;                                                        \
    _Pragma("unroll")                                                           \
    for (int _i = 0; _i < _l; _i++)                                             \
        if (_ok && (P)[_i & 0x7f] != (LIT)[_i]) _ok = 0;                        \
    _ok; })

/* The real host-authority sockets, matched by EXACT full path (the same list
   as pipeline.highRiskExact, /var/run spelled out). A workload cannot create
   a socket at these paths, so a name that matches here is the real service and
   needs no budget: the 5 s per-name repeat suppression bounds its volume. */
#define XH_UNIX_EXACT(P, N, LIT) ({                                            \
    int _l = (int)sizeof(LIT) - 1;                                              \
    int _ok = (N) == _l;                                                        \
    _Pragma("unroll")                                                           \
    for (int _i = 0; _i < _l; _i++)                                             \
        if (_ok && (P)[_i & 0x7f] != (LIT)[_i]) _ok = 0;                        \
    _ok; })
static __always_inline int xh_unix_exact_hi(const char *p, int n) {
    return XH_UNIX_EXACT(p, n, "/run/docker.sock") || XH_UNIX_EXACT(p, n, "/var/run/docker.sock") ||
           XH_UNIX_EXACT(p, n, "/run/podman/podman.sock") || XH_UNIX_EXACT(p, n, "/var/run/podman/podman.sock") ||
           XH_UNIX_EXACT(p, n, "/run/containerd/containerd.sock") || XH_UNIX_EXACT(p, n, "/var/run/containerd/containerd.sock") ||
           XH_UNIX_EXACT(p, n, "/run/crio/crio.sock") || XH_UNIX_EXACT(p, n, "/var/run/crio/crio.sock") ||
           XH_UNIX_EXACT(p, n, "/run/cri-dockerd.sock") || XH_UNIX_EXACT(p, n, "/var/run/cri-dockerd.sock") ||
           XH_UNIX_EXACT(p, n, "/run/dbus/system_bus_socket") || XH_UNIX_EXACT(p, n, "/var/run/dbus/system_bus_socket") ||
           XH_UNIX_EXACT(p, n, "/run/systemd/private") || XH_UNIX_EXACT(p, n, "/var/run/systemd/private") ||
           XH_UNIX_EXACT(p, n, "/run/snapd.socket") || XH_UNIX_EXACT(p, n, "/var/run/snapd.socket") ||
           XH_UNIX_EXACT(p, n, "/run/lxd/unix.socket") || XH_UNIX_EXACT(p, n, "/var/lib/lxd/unix.socket") ||
           XH_UNIX_EXACT(p, n, "/var/snap/lxd/common/lxd/unix.socket");
}

/* LOOSE look-alikes: a conservative mirror of pipeline.ClassifyUnixSocket's
   pattern rules. A workload can bind a name like this itself, so it only gets
   its own small capped budget (never the exact names' free pass). Path suffix
   rules never apply to an abstract name (first byte NUL): only the abstract
   prefixes below do. */
static __always_inline int xh_unix_high_risk(const char *p, int n) {
    if (n > 0 && p[0] == 0)
        return XH_UNIX_PREFIX(p, n, "\0/org/freedesktop/systemd1") || XH_UNIX_PREFIX(p, n, "\0/org/freedesktop/dbus") ||
               XH_UNIX_PREFIX(p, n, "\0dbus-");
    return XH_UNIX_SUFFIX(p, n, "docker.sock") || XH_UNIX_SUFFIX(p, n, "podman.sock") ||
           XH_UNIX_SUFFIX(p, n, "containerd.sock") || XH_UNIX_SUFFIX(p, n, "containerd-debug.sock") ||
           XH_UNIX_SUFFIX(p, n, "crio.sock") || XH_UNIX_SUFFIX(p, n, "cri-dockerd.sock") ||
           XH_UNIX_SUFFIX(p, n, "system_bus_socket") || XH_UNIX_SUFFIX(p, n, "/systemd/private") ||
           XH_UNIX_SUFFIX(p, n, "/snapd.socket") || XH_UNIX_SUFFIX(p, n, "/unix.socket") ||
           XH_UNIX_SUFFIX(p, n, "/keyring/ssh") || XH_UNIX_SUFFIX(p, n, "/openssh_agent") ||
           XH_UNIX_PREFIX(p, n, "/run/docker/") || XH_UNIX_PREFIX(p, n, "/var/run/docker/") ||
           XH_UNIX_PREFIX(p, n, "/tmp/ssh-") || XH_UNIX_PREFIX(p, n, "/run/user/");
}

static __always_inline void xh_unix_stat(__u32 idx) {
    __u64 *v = bpf_map_lookup_elem(&xh_unix_stats, &idx);
    if (v) __sync_fetch_and_add(v, 1);
}

static __always_inline int xh_unix_report(struct sock *peer, __u32 flavor) {
    if (!peer || !xh_scope_mode_on() || xh_is_self())
        return 0;
    __u64 slice = 0;
    if (!xh_scope_lookup(&slice) || !slice)
        return 0;
    struct unix_address *a = BPF_CORE_READ((struct unix_sock *)peer, addr);
    if (!a)
        return 0;
    int alen = BPF_CORE_READ(a, len);
    int n = alen - 2; /* offsetof(struct sockaddr_un, sun_path) */
    if (n <= 0)
        return 0;
    if (n > 108)
        n = 108;
    char path[128] = {};
    if (bpf_probe_read_kernel(path, n & 0x7f, (const char *)a->name + 2) != 0)
        return 0;
    /* a pathname socket's bound length includes its NUL: judge the name without it */
    int hn = n;
    if (hn > 0 && path[(hn - 1) & 0x7f] == 0)
        hn--;
    int exact = xh_unix_exact_hi(path, hn);
    int high = !exact && xh_unix_high_risk(path, hn);
    __u64 h = 0xcbf29ce484222325ULL; /* FNV-1a 64 over the valid bytes */
    for (int i = 0; i < 108; i++) {
        if (i >= n)
            break;
        h ^= (__u8)path[i];
        h *= 0x100000001b3ULL;
    }
    __u64 now = bpf_ktime_get_ns();
    struct xh_uconn_key k = { .slice = slice, .hash = h };
    __u64 *seen = bpf_map_lookup_elem(&xh_unix_seen, &k);
    if (seen && now - *seen < XH_UNIX_REPEAT_NS) {
        xh_unix_stat(2);
        return 0;
    }
    struct xh_unix_budget_val *b = bpf_map_lookup_elem(&xh_unix_budget, &slice);
    if (!b) {
        struct xh_unix_budget_val nb = { .window_start = now };
        bpf_map_update_elem(&xh_unix_budget, &slice, &nb, BPF_NOEXIST);
        b = bpf_map_lookup_elem(&xh_unix_budget, &slice);
        if (!b)
            return 0;
    }
    if (now - b->window_start >= XH_UNIX_BUDGET_WIN) {
        b->window_start = now;
        b->n = 0;
        b->hi = 0;
    }
    if (exact) {
        /* the real host-authority socket: no budget, the per-name repeat
           suppression above bounds it */
    } else if (high) {
        if (b->hi >= XH_UNIX_HI_BUDGET_MAX) {
            /* a refused look-alike is its OWN counter (hi_over): userspace
               raises a distinct critical alert, never "an ordinary flood" */
            b->hi_over++;
            xh_unix_stat(1);
            xh_scope_account(slice, 1);
            return 0;
        }
        b->hi++;
    } else {
        if (b->n >= XH_UNIX_BUDGET_MAX) {
            /* Counted, charged to the workload, and surfaced: userspace alerts
               when `over` grows (the first 64 distinct names already alerted). */
            b->over++;
            xh_unix_stat(1);
            xh_scope_account(slice, 1);
            return 0;
        }
        b->n++;
    }
    bpf_map_update_elem(&xh_unix_seen, &k, &now, BPF_ANY);
    /* a host-authority connect is HIGH priority (never shed as LOW traffic) */
    struct xh_unix_evt *e = xh_reserve_core(sizeof(*e), slice, (exact || high) ? 0 : 1, 1);
    if (!e)
        return 0;
    xh_fill_hdr(&e->hdr, XH_EV_UNIX_CONNECT);
    e->slice = slice;
    e->len = n;
    e->flavor = flavor;
    __builtin_memcpy(e->path, path, sizeof(e->path));
    bpf_ringbuf_submit(e, 0);
    xh_unix_stat(0);
    return 0;
}

SEC("kprobe/security_unix_stream_connect")
int kp_unix_stream_connect(struct pt_regs *ctx) {
    return xh_unix_report((struct sock *)PT_REGS_PARM2(ctx), 0);
}

SEC("kprobe/security_unix_may_send")
int kp_unix_may_send(struct pt_regs *ctx) {
    struct socket *other = (struct socket *)PT_REGS_PARM2(ctx);
    if (!other)
        return 0;
    return xh_unix_report(BPF_CORE_READ(other, sk), 1);
}

static __always_inline int xh_emit_net_close(struct sock *sk, __u32 protocol) {
    if (xh_is_self() || !sk) return 0;
    if (xh_scope_mode_on()) {
        /* Report what is still pending for both directions BEFORE the close
           record, then forget the socket. */
        xh_flow_flush(sk, 0, 1);
        xh_flow_flush(sk, 1, 1);
    }
    /* Decide before reserving: a reserved-then-discarded record would count
       as emitted for its workload but never arrive. */
    __u16 family = 0;
    BPF_CORE_READ_INTO(&family, sk, __sk_common.skc_family);
    if (family != 2 && family != 10)
        return 0;
    struct xh_net_close_evt *e = xh_reserve_lo(sizeof(*e));
    if (!e) return 0;
    xh_fill_hdr(&e->hdr, XH_EV_NET_CLOSE);
    e->family = family;
    e->protocol = protocol;
    xh_sock_addrs(sk, family, &e->daddr, &e->saddr);
    __u16 dport = 0;
    BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
    e->dport = bpf_ntohs(dport);
    BPF_CORE_READ_INTO(&e->sport, sk, __sk_common.skc_num);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("kprobe/tcp_close")
int kprobe_tcp_close(struct pt_regs *ctx) {
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    __u64 fkey = bpf_get_current_pid_tgid();
    struct xh_fcgi_frame *ff = bpf_map_lookup_elem(&xh_fcgi_frame_map, &fkey);
    if (ff && ff->sk == (__u64)sk) bpf_map_delete_elem(&xh_fcgi_frame_map, &fkey);
    return xh_emit_net_close(sk, 6);
}

/* udp_destroy_sock is called by the UDP protocol destructor when the socket
   is released. It is an optional symbol and each kernel's attachment result
   is reported by the loader's per-program coverage status. */
SEC("kprobe/udp_destroy_sock")
int kprobe_udp_destroy_sock(struct pt_regs *ctx) {
    return xh_emit_net_close((struct sock *)PT_REGS_PARM1(ctx), 17);
}

/* AF_INET6 UDP sockets are released through udpv6_destroy_sock, which does not
   call udp_destroy_sock; without this hook a v6 UDP socket's close is never seen. */
SEC("kprobe/udpv6_destroy_sock")
int kprobe_udpv6_destroy_sock(struct pt_regs *ctx) {
    return xh_emit_net_close((struct sock *)PT_REGS_PARM1(ctx), 17);
}

SEC("kprobe/tcp_recvmsg")
int kprobe_tcp_recvmsg(struct pt_regs *ctx) {
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    struct msghdr *msg = (struct msghdr *)PT_REGS_PARM2(ctx);
    xh_save_netbytes_ctx(sk, 1 /* in */, 0, 6 /* TCP */, NULL);
    xh_stash_fcgi_recv(sk, msg);
    xh_dns_stash_recv(sk, msg, 6);
    return 0;
}

SEC("kretprobe/tcp_sendmsg")
int kretprobe_tcp_sendmsg(struct pt_regs *ctx) {
    xh_emit_netbytes_return(ctx);
    return 0;
}

/* UDP byte accounting — same wire format, different L4. Useful for
   DNS, QUIC, and other UDP-based services. udp_sendmsg/recvmsg have
   the same (sk, msg, size) prefix in kernel versions xhelix supports. */
SEC("kprobe/udp_sendmsg")
int kprobe_udp_sendmsg(struct pt_regs *ctx) {
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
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
    xh_save_netbytes_ctx(sk, 0, quic, 17 /* UDP */, (struct msghdr *)PT_REGS_PARM2(ctx));
    xh_dns_capture_query(sk, (struct msghdr *)PT_REGS_PARM2(ctx), (__u32)PT_REGS_PARM3(ctx), 17);
    return 0;
}

SEC("kprobe/udp_recvmsg")
int kprobe_udp_recvmsg(struct pt_regs *ctx) {
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    xh_save_netbytes_ctx(sk, 1, 0, 17 /* UDP */, (struct msghdr *)PT_REGS_PARM2(ctx));
    xh_dns_stash_recv(sk, (struct msghdr *)PT_REGS_PARM2(ctx), 17);
    return 0;
}

SEC("kretprobe/udp_sendmsg")
int kretprobe_udp_sendmsg(struct pt_regs *ctx) {
    xh_emit_netbytes_return(ctx);
    return 0;
}

SEC("kretprobe/udp_recvmsg")
int kretprobe_udp_recvmsg(struct pt_regs *ctx) {
    xh_emit_netbytes_return(ctx);
    xh_dns_recv_return(PT_REGS_RC(ctx));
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
