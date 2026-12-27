package ebpf

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/xhelix/xhelix/pkg/dbsemantic"
	"github.com/xhelix/xhelix/pkg/dnscapture"
	"github.com/xhelix/xhelix/pkg/fastcgi"
	"github.com/xhelix/xhelix/pkg/model"
)

var (
	osReadlink = os.Readlink
	osReadFile = os.ReadFile
	itoa       = strconv.Itoa
)

// isSocketFd reports whether /proc/<pid>/fd/<fd> resolves to a
// socket: target. Best-effort: missing pid races aren't fatal.
func isSocketFd(pid uint32, fd int) bool {
	link, err := osReadlink("/proc/" + itoa(int(pid)) + "/fd/" + itoa(fd))
	if err != nil {
		return false
	}
	return strings.HasPrefix(link, "socket:")
}

// sanitiseArgv joins NUL-separated argv into a space-separated string,
// truncated to 1 KB so a single huge command line can't bloat events.
func sanitiseArgv(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	const cap = 1024
	if len(body) > cap {
		body = body[:cap]
	}
	out := make([]byte, 0, len(body))
	for _, b := range body {
		if b == 0 {
			out = append(out, ' ')
		} else if b < 32 || b > 126 {
			// non-printable → control char marker; preserves length
			out = append(out, '?')
		} else {
			out = append(out, b)
		}
	}
	return string(strings.TrimSpace(string(out)))
}

// xhEventHdr is the stable legacy prefix. Kind bit 31 declares the v2
// process-generation extension; unmarked records retain their old offsets.
type xhEventHdr struct {
	TsNs     uint64
	Kind     uint32
	PID      uint32
	TID      uint32
	PPID     uint32
	UID      uint32
	GID      uint32
	CGroupID uint64
	Comm     [16]byte
}

// hdrSize is the wire size of xhEventHdr; binary.Read rejects buffers
// smaller than this. 6 uint32 fields after the leading uint64.
const hdrSize = 8 + 4*6 + 8 + 16 // 56

// Kind flag bits (mirror XH_HDR_V2_FLAG / XH_HDR_V3_FLAG in all.bpf.c).
// v2 appends process_start_boot_ns + event_boot_ns (16 bytes). v3 (only valid
// together with v2) appends parent_start_boot_ns(8) + pid_ns_inum(4) +
// parent_pid_ns_inum(4). Payload offsets follow the extended header.
const (
	hdrV2Flag = uint32(1) << 31
	hdrV3Flag = uint32(1) << 30
)

// defaultBoolTags is the set of boolean-shaped tags that every
// ebpf.* event pre-populates with "false".
//
// This is the fix for the most common rule-authoring trap: writing
// `event.tags["X"] != "true"` only to have CEL error on missing key.
// With every documented tag pre-set, rule expressions evaluate
// without the `has()` guard.
var defaultBoolTags = []string{
	"stdin_is_socket", "stdout_is_socket", "from_memfd",
	"ptrace_attach", "bpf_syscall", "mod_load", "mount",
	"outbound", "uid0_transition", "mprotect_rwx",
	"jit_allowlisted", "package_managed", "first_seen_image",
	"proc_scrape", "cred_proc_scrape",
}

// Decode parses a single ringbuf record into a model.Event.
//
// Returns an error if the record is shorter than the header or the
// payload doesn't match the kind. Unknown kinds project to a generic
// event tagged with their numeric kind so future kernel programs do
// not silently break the userspace path.
func Decode(raw []byte) (model.Event, error) {
	if len(raw) < hdrSize {
		return model.Event{}, fmt.Errorf("ebpf decode: record %d bytes < header %d", len(raw), hdrSize)
	}
	r := bytes.NewReader(raw)
	var h xhEventHdr
	if err := binary.Read(r, binary.LittleEndian, &h); err != nil {
		return model.Event{}, fmt.Errorf("ebpf decode header: %w", err)
	}
	offset := hdrSize
	var startBootNS, eventBootNS uint64
	var parentStartBootNS uint64
	var pidNS, parentPIDNS uint32
	if h.Kind&hdrV3Flag != 0 && h.Kind&hdrV2Flag == 0 {
		return model.Event{}, fmt.Errorf("ebpf decode: v3 lineage flag without v2 identity flag")
	}
	if h.Kind&hdrV2Flag != 0 {
		h.Kind &^= hdrV2Flag
		if len(raw) < hdrSize+16 {
			return model.Event{}, fmt.Errorf("ebpf decode: truncated v2 identity header")
		}
		startBootNS = binary.LittleEndian.Uint64(raw[hdrSize : hdrSize+8])
		eventBootNS = binary.LittleEndian.Uint64(raw[hdrSize+8 : hdrSize+16])
		offset += 16
	}
	if h.Kind&hdrV3Flag != 0 {
		h.Kind &^= hdrV3Flag
		if len(raw) < hdrSize+32 {
			return model.Event{}, fmt.Errorf("ebpf decode: truncated v3 lineage header")
		}
		parentStartBootNS = binary.LittleEndian.Uint64(raw[hdrSize+16 : hdrSize+24])
		pidNS = binary.LittleEndian.Uint32(raw[hdrSize+24 : hdrSize+28])
		parentPIDNS = binary.LittleEndian.Uint32(raw[hdrSize+28 : hdrSize+32])
		offset += 16
	}

	ev := model.NewEvent(sensorForKind(EventKind(h.Kind)), severityForKind(EventKind(h.Kind)))
	ev.PID = h.PID
	ev.TID = h.TID
	ev.ParentPID = h.PPID
	ev.UID = h.UID
	ev.GID = h.GID
	ev.CGroupID = h.CGroupID
	ev.Comm = nullTerm(h.Comm[:])
	if startBootNS != 0 && eventBootNS >= startBootNS {
		ev.KernelIdentity = &model.KernelIdentity{StartBootNS: startBootNS, EventBootNS: eventBootNS, PIDNamespaceID: uint64(pidNS)}
		// The parent generation must predate the child's; anything else is a
		// torn read (real_parent changed mid-record) and is reported unknown.
		if parentStartBootNS != 0 && parentStartBootNS <= startBootNS {
			ev.KernelIdentity.ParentStartBootNS = parentStartBootNS
			ev.KernelIdentity.ParentPIDNamespaceID = uint64(parentPIDNS)
		}
	}
	// Pre-populate every documented bool-shaped tag with "false" so
	// CEL rules that test `event.tags["X"] == "true"` never error
	// on missing keys. Later decode functions override the ones
	// that actually apply.
	for _, k := range defaultBoolTags {
		ev.Tags[k] = "false"
	}
	ev.Tags["kind"] = EventKind(h.Kind).String()
	ev.Tags["ts_ns"] = fmt.Sprintf("%d", h.TsNs)

	payload := raw[offset:]
	switch EventKind(h.Kind) {
	case KindProcSpawn:
		decodeProcSpawn(payload, &ev)
	case KindProcCred:
		decodeProcCred(payload, &ev)
	case KindFileOpen:
		decodeFileOpen(payload, &ev)
	case KindNetConnect, KindNetBind:
		decodeNetEvent(payload, &ev)
	case KindNetAccept:
		decodeNetAcceptEvent(payload, &ev)
	case KindProcFork:
		if err := decodeProcFork(payload, &ev, h); err != nil {
			return model.Event{}, err
		}
	case KindNetClose, KindNetUDPClose:
		decodeNetCloseEvent(payload, &ev)
	case KindNetBytes:
		decodeNetBytesEvent(payload, &ev)
	case KindNetRawSock:
		decodeRawSockEvent(payload, &ev)
	case KindCapSet:
		decodeCapSetEvent(payload, &ev)
	case KindCgroupMove:
		// src_slice_id u64, dst_cgroup_id u64, target_pid u32, threadgroup u32
		if len(payload) >= 24 {
			ev.Tags["src_slice_id"] = strconv.FormatUint(binary.LittleEndian.Uint64(payload[0:8]), 10)
			ev.Tags["dst_cgroup_id"] = strconv.FormatUint(binary.LittleEndian.Uint64(payload[8:16]), 10)
			ev.Tags["target_pid"] = strconv.FormatUint(uint64(binary.LittleEndian.Uint32(payload[16:20])), 10)
		}
		ev.Severity = model.SeverityWarn
	case KindUnixConnect:
		decodeUnixConnectEvent(payload, &ev)
	case KindPivotRoot:
		ev.Tags["pivot_root"] = "true"
		ev.Severity = model.SeverityWarn
	case KindUnshare:
		decodeUnshareEvent(payload, &ev)
	case KindSSLRead:
		decodeSSLReadEvent(payload, &ev)
	case KindDBQuery:
		decodeDBQueryEvent(payload, &ev)
	case KindFCGIRequest:
		decodeFCGIRequestEvent(&ev, payload)
	case KindFCGICtl:
		decodeFCGICtlEvent(&ev, payload)
	case KindFCGIUnix:
		decodeFCGIUnixEvent(&ev, payload)
	case KindFileWrite:
		if err := decodeFileWriteEvent(&ev, payload); err != nil {
			return model.Event{}, err
		}
	case KindFileTaintHit:
		if err := decodeFileTaintHitEvent(&ev, payload); err != nil {
			return model.Event{}, err
		}
	case KindBPFSyscall:
		decodeBPFSyscall(payload, &ev)
	case KindPtrace:
		decodePtrace(payload, &ev)
	case KindMprotectRWX:
		decodeMprotect(payload, &ev)
	case KindModLoad:
		ev.Tags["mod_load"] = "true"
	case KindMount:
		ev.Tags["mount"] = "true"
	case KindProcScrape:
		decodeProcScrape(payload, &ev)
	case KindDNSQuery, KindDNSAnswer:
		if err := decodeDNSEvent(payload, &ev, EventKind(h.Kind)); err != nil {
			return model.Event{}, err
		}
	}
	return ev, nil
}

// decodeProcScrape parses an XH_EV_PROC_SCRAPE payload:
//
//	target_kind(4) | _pad(4) | path(XH_PATH_MAX=256).
//
// target_kind values mirror the C-side XH_PROC_SCRAPE_* enum.
// The userspace decoder parses the target PID out of the path
// (e.g. /proc/12345/environ → target_pid=12345); allowlist policy
// is the responsibility of sensors/procscrape, not this layer.
func decodeProcScrape(b []byte, ev *model.Event) {
	if len(b) < 8 {
		return
	}
	targetKind := binary.LittleEndian.Uint32(b[0:4])
	// b[4:8] is padding
	path := ""
	if len(b) >= 8+256 {
		path = nullTerm(b[8 : 8+256])
	}
	ev.Tags["path"] = path

	switch targetKind {
	case 1:
		ev.Tags["scrape_kind"] = "environ"
	case 2:
		ev.Tags["scrape_kind"] = "maps"
	case 3:
		ev.Tags["scrape_kind"] = "mem"
	case 4:
		ev.Tags["scrape_kind"] = "status"
	case 5:
		ev.Tags["scrape_kind"] = "cmdline"
	case 6:
		ev.Tags["scrape_kind"] = "auxv"
	default:
		ev.Tags["scrape_kind"] = fmt.Sprintf("%d", targetKind)
	}

	// Parse target PID out of the path. Format: /proc/<pid>/...
	// or /proc/<pid>/task/<tid>/... — we want the outer pid.
	if strings.HasPrefix(path, "/proc/") {
		rest := path[len("/proc/"):]
		if slash := strings.IndexByte(rest, '/'); slash > 0 {
			pidStr := rest[:slash]
			if _, err := strconv.Atoi(pidStr); err == nil {
				ev.Tags["target_pid"] = pidStr
			}
		}
	}

	// The reader's own identity is already populated from the
	// event header into ev.PID/ev.Comm/ev.UID by the outer Decode.
	ev.Tags["proc_scrape"] = "true"
}

// decodeProcFork re-projects an XH_EV_PROC_FORK record onto the CHILD so the
// pipeline's process-tree path admits it like any other process event. The
// header described the forking parent (current task); its generation becomes
// the child's ParentStartBootNS. Payload:
//
//	child_pid(4) | child_pid_ns_inum(4) | child_start_boot_ns(8) | child_cgroup_id(8)
//
// A fork record without a kernel generation for either side is rejected:
// a child node keyed by bare PID would be indistinguishable from PID reuse.
func decodeProcFork(b []byte, ev *model.Event, h xhEventHdr) error {
	if len(b) < 24 {
		return fmt.Errorf("ebpf decode: truncated proc_fork payload")
	}
	childPID := binary.LittleEndian.Uint32(b[0:4])
	childNS := binary.LittleEndian.Uint32(b[4:8])
	childStart := binary.LittleEndian.Uint64(b[8:16])
	childCG := binary.LittleEndian.Uint64(b[16:24])
	parent := ev.KernelIdentity
	if childPID == 0 || childPID == h.PID || childStart == 0 || parent == nil || parent.StartBootNS == 0 || childStart < parent.StartBootNS || parent.EventBootNS < childStart {
		return fmt.Errorf("ebpf decode: proc_fork without consistent kernel generations")
	}
	ev.PID = childPID
	ev.TID = childPID
	ev.ParentPID = h.PID
	if childCG != 0 {
		ev.CGroupID = childCG
	}
	ki := &model.KernelIdentity{
		StartBootNS:          childStart,
		EventBootNS:          parent.EventBootNS,
		PIDNamespaceID:       uint64(childNS),
		ParentStartBootNS:    parent.StartBootNS,
		ParentPIDNamespaceID: parent.PIDNamespaceID,
		ParentCGroupID:       h.CGroupID,
	}
	ev.Tags["parent_cgroup_id"] = strconv.FormatUint(h.CGroupID, 10)
	// Extended payload: the child's own real_parent. clone(CLONE_PARENT) makes
	// it the forker's parent, not the forker; the header describes the forker,
	// so naming it would be a WRONG parent. Use the child's real_parent instead
	// (its cgroup is not carried, so the legacy-parent upgrade, which requires
	// it, is deliberately unavailable for such edges).
	if len(b) >= 40 {
		realPPID := binary.LittleEndian.Uint32(b[24:28])
		realNS := binary.LittleEndian.Uint32(b[28:32])
		realStart := binary.LittleEndian.Uint64(b[32:40])
		if realPPID != 0 && realPPID != h.PID {
			if realStart == 0 || realStart > childStart {
				return fmt.Errorf("ebpf decode: proc_fork real parent without consistent generation")
			}
			ev.ParentPID = realPPID
			ki.ParentStartBootNS = realStart
			ki.ParentPIDNamespaceID = uint64(realNS)
			ki.ParentCGroupID = 0
			delete(ev.Tags, "parent_cgroup_id")
			ev.Tags["fork_clone_parent"] = "true"
			// The forker (header process) is NOT the edge parent but its
			// provenance must still reach the child (no taint laundering).
			ev.Tags["fork_forker_pid"] = strconv.FormatUint(uint64(h.PID), 10)
			ev.Tags["fork_forker_start_boot_ns"] = strconv.FormatUint(parent.StartBootNS, 10)
			ev.Tags["fork_forker_pid_ns"] = strconv.FormatUint(parent.PIDNamespaceID, 10)
		}
	}
	// P2b-D: the child's audit session identity (fork payload bytes 40..48).
	if len(b) >= 48 {
		ki.AuditSessionObserved = true
		ki.AuditLoginUID = binary.LittleEndian.Uint32(b[40:44])
		ki.AuditSessionID = binary.LittleEndian.Uint32(b[44:48])
	}
	ev.KernelIdentity = ki
	ev.Tags["fork_only"] = "true" // until a later proc_spawn (exec) for the same generation
	return nil
}

// decodeNetAcceptEvent parses an XH_EV_NET_ACCEPT payload:
//
//	family(4) | daddr(16) | dport(2) | sport(2) | saddr(16)
//
// Socket perspective, like the byte/close records: dst_* is the REMOTE peer
// and src_port is the local (listening) port, so connstate joins all three on
// one tuple. outbound stays "false"; direction=inbound.
func decodeNetAcceptEvent(b []byte, ev *model.Event) {
	if len(b) < 4+16+2+2 {
		return
	}
	family := binary.LittleEndian.Uint32(b[0:4])
	peer := b[4:20]
	peerPort := binary.LittleEndian.Uint16(b[20:22])
	localPort := binary.LittleEndian.Uint16(b[22:24])
	var local []byte
	if len(b) >= 4+16+2+2+16 {
		local = b[24:40]
	}
	stampAddrs(ev, family, peer, local, true)
	ev.Tags["dst_port"] = fmt.Sprintf("%d", peerPort)
	ev.Tags["peer_ip"] = ev.Tags["dst_ip"]
	ev.Tags["peer_port"] = ev.Tags["dst_port"]
	if localPort != 0 {
		ev.Tags["src_port"] = fmt.Sprintf("%d", localPort)
		ev.Tags["local_port"] = ev.Tags["src_port"]
	}
	ev.Tags["protocol"] = "tcp"
	ev.Tags["direction"] = "inbound"
	ev.Tags["accept"] = "true"
}

// stampAddrs writes the socket-perspective peer (dst_ip) and, when the
// record carries it, the local address (local_ip). IPv4 lives in bytes
// [12..15] of the 16-byte network-order buffer; an AF_INET6 record whose
// address is v4-mapped (::ffff:a.b.c.d) renders as the dotted IPv4 (so a
// dual-stack socket and an AF_INET socket to the same peer agree) and is
// flagged dst_v4mapped. An all-zero peer (an unconnected UDP socket whose
// peer the kernel could not recover) leaves dst_ip unset and sets
// peer_unknown=true rather than reporting 0.0.0.0/:: as a destination.
func stampAddrs(ev *model.Event, family uint32, peer, local []byte, keepZeroPeer bool) {
	switch family {
	case 2:
		ev.Tags["family"] = "inet"
	case 10:
		ev.Tags["family"] = "inet6"
	default:
		ev.Tags["family"] = fmt.Sprintf("%d", family)
		return
	}
	if len(peer) >= 16 {
		if !keepZeroPeer && allZero(peer[:16]) {
			ev.Tags["peer_unknown"] = "true"
		} else {
			ip, mapped := addrFromBytes(family, peer[:16])
			ev.Tags["dst_ip"] = ip
			if mapped {
				ev.Tags["dst_v4mapped"] = "true"
			}
		}
	}
	if len(local) >= 16 && !allZero(local[:16]) {
		ip, _ := addrFromBytes(family, local[:16])
		ev.Tags["local_ip"] = ip
	}
}

func addrFromBytes(family uint32, b []byte) (string, bool) {
	if family == 2 {
		return net.IPv4(b[12], b[13], b[14], b[15]).String(), false
	}
	ip := net.IP(append([]byte(nil), b[:16]...))
	return ip.String(), ip.To4() != nil
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func decodeProcSpawn(b []byte, ev *model.Event) {
	if len(b) < 256 {
		return
	}
	ev.Image = nullTerm(b[:256])

	// Wire format (matches struct xh_proc_spawn in all.bpf.c):
	//   filename(256) | from_memfd(4) | stdin_is_socket(4) | stdout_is_socket(4)
	if len(b) >= 260 {
		if binary.LittleEndian.Uint32(b[256:260]) != 0 {
			ev.Tags["from_memfd"] = "true"
		}
	}
	if len(b) >= 264 {
		if binary.LittleEndian.Uint32(b[260:264]) != 0 {
			ev.Tags["stdin_is_socket"] = "true"
		}
	}
	if len(b) >= 268 {
		if binary.LittleEndian.Uint32(b[264:268]) != 0 {
			ev.Tags["stdout_is_socket"] = "true"
		}
	}

	// P2b-D audit session identity (absent in records from older objects).
	if len(b) >= 276 && ev.KernelIdentity != nil {
		ev.KernelIdentity.AuditSessionObserved = true
		ev.KernelIdentity.AuditLoginUID = binary.LittleEndian.Uint32(b[268:272])
		ev.KernelIdentity.AuditSessionID = binary.LittleEndian.Uint32(b[272:276])
	}

	// P2b-G: the executed image's inode and whether the kernel found it in the
	// written-inode map (absent in records from older objects).
	if len(b) >= 296 {
		ev.Tags["exe_ino"] = strconv.FormatUint(binary.LittleEndian.Uint64(b[280:288]), 10)
		ev.Tags["exe_dev"] = strconv.FormatUint(uint64(binary.LittleEndian.Uint32(b[288:292])), 10)
		if binary.LittleEndian.Uint32(b[292:296]) != 0 {
			ev.Tags["written_hit"] = "true"
		}
	}

	// Fallback when the kernel-side filename read came back empty.
	if ev.Image == "" && ev.PID > 0 {
		if path, err := osReadlink("/proc/" + itoa(int(ev.PID)) + "/exe"); err == nil {
			ev.Image = path
		}
	}
	if strings.HasPrefix(ev.Image, "/memfd:") ||
		strings.HasPrefix(ev.Image, "/proc/self/fd/") {
		ev.Tags["from_memfd"] = "true"
	}

	// /proc fallback for socket-fd detection — kicks in only when
	// the eBPF walk didn't already populate the tag.
	if ev.PID > 0 {
		if ev.Tags["stdin_is_socket"] != "true" && isSocketFd(ev.PID, 0) {
			ev.Tags["stdin_is_socket"] = "true"
		}
		if ev.Tags["stdout_is_socket"] != "true" && isSocketFd(ev.PID, 1) {
			ev.Tags["stdout_is_socket"] = "true"
		}
	}
	ev.Tags["path"] = ev.Image

	decodeSpawnArgv(b, ev)
}

// Spawn argv accounting (process-wide; surfaced through Health).
var (
	spawnArgvKernel      atomic.Uint64
	spawnArgvProc        atomic.Uint64
	spawnArgvUnavailable atomic.Uint64
)

// SpawnArgvCounts returns how many proc_spawn records took their argv from the
// kernel capture, from the /proc fallback, or had none.
func SpawnArgvCounts() (kernel, proc, unavailable uint64) {
	return spawnArgvKernel.Load(), spawnArgvProc.Load(), spawnArgvUnavailable.Load()
}

// spawnArgvOff is the payload offset of the kernel-captured argv
// (struct xh_proc_spawn: argv_len, argv_flags, argv[XH_ARGV_MAX]).
const (
	spawnArgvOff = 296
	spawnArgvMax = 1024
)

// decodeSpawnArgv sets argv/argc and argv_source=kernel|proc|unavailable. The
// kernel copy is taken at exec time, so it survives a process that exits before
// this record is decoded; /proc/<pid>/cmdline is only a fallback for objects
// without the capture (or a failed kernel read) and is empty for an exited
// process.
func decodeSpawnArgv(b []byte, ev *model.Event) {
	if len(b) >= spawnArgvOff+8 {
		n := int(binary.LittleEndian.Uint32(b[spawnArgvOff : spawnArgvOff+4]))
		flags := binary.LittleEndian.Uint32(b[spawnArgvOff+4 : spawnArgvOff+8])
		if n > spawnArgvMax {
			n = spawnArgvMax
		}
		if n > 0 && len(b) >= spawnArgvOff+8+n {
			body := b[spawnArgvOff+8 : spawnArgvOff+8+n]
			ev.Tags["argv"] = sanitiseArgv(body)
			ev.Tags["argc"] = itoa(strings.Count(string(body), "\x00"))
			ev.Tags["argv_source"] = "kernel"
			if flags&1 != 0 {
				ev.Tags["argv_truncated"] = "true"
			}
			spawnArgvKernel.Add(1)
			return
		}
	}
	if ev.PID > 0 {
		if body, err := osReadFile("/proc/" + itoa(int(ev.PID)) + "/cmdline"); err == nil && len(body) > 0 {
			ev.Tags["argv"] = sanitiseArgv(body)
			ev.Tags["argc"] = itoa(strings.Count(string(body), "\x00"))
			ev.Tags["argv_source"] = "proc"
			spawnArgvProc.Add(1)
			return
		}
	}
	ev.Tags["argv_source"] = "unavailable"
	spawnArgvUnavailable.Add(1)
}

func decodeProcCred(b []byte, ev *model.Event) {
	if len(b) < 8 {
		return
	}
	old := binary.LittleEndian.Uint32(b[0:4])
	nu := binary.LittleEndian.Uint32(b[4:8])
	ev.Tags["old_uid"] = fmt.Sprintf("%d", old)
	ev.Tags["new_uid"] = fmt.Sprintf("%d", nu)
	if nu == 0 && old != 0 {
		ev.Severity = model.SeverityCritical
		ev.Tags["uid0_transition"] = "true"
	}
}

func decodeFileOpen(b []byte, ev *model.Event) {
	if len(b) < 256 {
		return
	}
	path := nullTerm(b[:256])
	ev.Tags["path"] = path
	if len(b) >= 260 {
		flags := binary.LittleEndian.Uint32(b[256:260])
		ev.Tags["flags"] = fmt.Sprintf("%#x", flags)
	}
}

func decodeNetEvent(b []byte, ev *model.Event) {
	if len(b) < 4+16+2 {
		return
	}
	family := binary.LittleEndian.Uint32(b[0:4])
	addr := b[4:20]
	port := binary.LittleEndian.Uint16(b[20:22])
	var local []byte
	if len(b) >= 4+16+2+2+16 {
		local = b[24:40]
	}
	stampAddrs(ev, family, addr, local, true)
	ev.Tags["dst_port"] = fmt.Sprintf("%d", port)
	// sport is the new field added by T0.4. Older programs (or
	// the sys_enter_connect tracepoint variant) emit zero, which
	// we propagate as src_port=0 — the dispatch layer tolerates
	// it (see pkg/connstate.Tuple docs).
	if len(b) >= 4+16+2+2 {
		sport := binary.LittleEndian.Uint16(b[22:24])
		if sport != 0 {
			ev.Tags["src_port"] = fmt.Sprintf("%d", sport)
		}
	}
	// proto (offset 40, added by UDPTAG): the socket's IP protocol, set by the
	// connect and bind programs from the kernel socket. Only tcp and udp are
	// named; 0 (not resolved), any other protocol and an older object without
	// the byte leave the record untagged, so nothing is ever guessed.
	if len(b) >= 4+16+2+2+16+1 {
		switch b[40] {
		case 6:
			ev.Tags["protocol"] = "tcp"
		case 17:
			ev.Tags["protocol"] = "udp"
		}
	}
	ev.Tags["outbound"] = "true"
}

// decodeNetBytesEvent parses an XH_EV_NET_BYTES payload:
// family(4) | daddr(16) | dport(2) | sport(2) | bytes(4) | dir(1) |
// quic(1) | protocol(1) | pad(2). Current objects emit successful return
// bytes; older objects emitted requested entry sizes and omit protocol.
func decodeNetBytesEvent(b []byte, ev *model.Event) {
	if len(b) < 4+16+2+2+4+1 {
		return
	}
	family := binary.LittleEndian.Uint32(b[0:4])
	addr := b[4:20]
	dport := binary.LittleEndian.Uint16(b[20:22])
	sport := binary.LittleEndian.Uint16(b[22:24])
	bytes := binary.LittleEndian.Uint32(b[24:28])
	dir := b[28]
	// b[29] = quic, b[30] = protocol (0 in legacy objects; treated as TCP).
	quicConfirmed := len(b) > 29 && b[29] == 1

	var local []byte
	if len(b) >= 48 {
		local = b[32:48]
	}
	stampAddrs(ev, family, addr, local, false)
	ev.Tags["dst_port"] = fmt.Sprintf("%d", dport)
	if sport != 0 {
		ev.Tags["src_port"] = fmt.Sprintf("%d", sport)
	}
	ev.Tags["bytes"] = fmt.Sprintf("%d", bytes)
	if len(b) > 30 {
		ev.Tags["byte_count_basis"] = "kernel_successful_return"
	} else {
		ev.Tags["byte_count_basis"] = "legacy_requested"
	}
	if dir == 0 {
		ev.Tags["dir"] = "out"
	} else {
		ev.Tags["dir"] = "in"
	}
	if quicConfirmed {
		ev.Tags["quic_confirmed"] = "1"
	}
	if len(b) > 31 && b[31]&1 != 0 {
		// Unconnected UDP socket: the peer (if any) came from the message's
		// sockaddr, not from the socket, and no connect() ever named it.
		ev.Tags["udp_unconnected"] = "true"
		if b[31]&2 != 0 {
			// The local port was explicitly bound (SOCK_BINDPORT_LOCK): a
			// server-style socket, not an ephemeral autobind.
			ev.Tags["udp_bound"] = "true"
		}
	}
	if len(b) > 30 {
		switch b[30] {
		case 6:
			ev.Tags["protocol"] = "tcp"
		case 17:
			ev.Tags["protocol"] = "udp"
		}
	}
}

// decodeNetCloseEvent parses family(4)|protocol(4)|daddr(16)|dport(2)|sport(2)|saddr(16, optional).
func decodeNetCloseEvent(b []byte, ev *model.Event) {
	if len(b) < 28 {
		return
	}
	family := binary.LittleEndian.Uint32(b[:4])
	protocol := binary.LittleEndian.Uint32(b[4:8])
	addr := b[8:24]
	var local []byte
	if len(b) >= 44 {
		local = b[28:44]
	}
	stampAddrs(ev, family, addr, local, false)
	ev.Tags["dst_port"] = fmt.Sprintf("%d", binary.LittleEndian.Uint16(b[24:26]))
	ev.Tags["src_port"] = fmt.Sprintf("%d", binary.LittleEndian.Uint16(b[26:28]))
	switch protocol {
	case 6:
		ev.Tags["protocol"] = "tcp"
	case 17:
		ev.Tags["protocol"] = "udp"
	}
}

// decodeDBQueryEvent parses an XH_EV_DB_QUERY payload:
// dport(2) | dlen(2) | data[XH_DB_BUF_MAX]. It runs the coarse DB semantic
// parser (pkg/dbsemantic) over the captured leading bytes and stamps the
// resulting (engine, verb, object) — the SP-3 fidelity lift. fidelity=coarse
// by construction (leading packet, single object).
func decodeDBQueryEvent(b []byte, ev *model.Event) {
	if len(b) < 4 {
		return
	}
	dport := binary.LittleEndian.Uint16(b[0:2])
	dlen := binary.LittleEndian.Uint16(b[2:4])
	ev.Tags["dst_port"] = fmt.Sprintf("%d", dport)
	data := b[4:]
	if int(dlen) < len(data) {
		data = data[:dlen]
	}
	engine := dbsemantic.EngineForPort(fmt.Sprintf("%d", dport))
	if engine == "" {
		return
	}
	res, ok := dbsemantic.Parse(engine, data)
	if !ok {
		// Handshake / binary / prepared-statement traffic — record the engine
		// contact but no verb (honest: not every packet is a classifiable query).
		ev.Tags["db_engine"] = engine
		return
	}
	ev.Tags["db_engine"] = res.Engine
	ev.Tags["db_verb"] = res.Verb
	if res.QueryFingerprint != "" {
		ev.Tags["db_query_fingerprint"] = res.QueryFingerprint
	}
	if res.Object != "" {
		ev.Tags["db_object"] = res.Object
	}
	ev.Tags["fidelity"] = "coarse"
}

// decodeFCGIRequestEvent parses an XH_EV_FCGI_REQUEST payload:
// buf_len(4 LE) | buf[buf_len]. The buf is the leading bytes php-fpm
// received on a FastCGI connection (nginx→php-fpm). We stamp coarse
// per-request identity (method/uri/host/script + FastCGI requestId);
// PID/comm come from the event header (the receiving php-fpm worker).
// fidelity=coarse by construction: single-recv, first iovec only.
// decodeFCGIRequestEvent parses an XH_EV_FCGI_REQUEST payload:
// buf_len(4 LE) | buf[buf_len]. The buf is the name-value CONTENT of a FastCGI
// PARAMS record (NOT a record stream — the recv-side capture emits the content
// recv that follows a PARAMS header), so we parse it directly as name-value
// pairs. host prefers HTTP_HOST, falling back to SERVER_NAME (the nginx vhost).
func decodeFCGIRequestEvent(ev *model.Event, b []byte) {
	ev.Tags["kind"] = "fcgi_request"
	if len(b) < 4 {
		return
	}
	rawLen := binary.LittleEndian.Uint32(b[:4])
	// Bit 31: the kernel captured fewer bytes than the PARAMS record content
	// (the 1024-byte cap cut it): HTTP_HOST etc. may be missing.
	if rawLen&0x80000000 != 0 {
		ev.Tags["params_truncated"] = "true"
		rawLen &^= 0x80000000
	}
	blen := int(rawLen)
	data := b[4:]
	if blen < len(data) {
		data = data[:blen]
	}
	r, ok := fastcgi.ParseParams(data)
	if !ok {
		return
	}
	// Every value is client controlled (nginx forwards HTTP_HOST, REQUEST_URI
	// verbatim): sanitise + bound here, at ingest. The trusted vhost label is
	// SERVER_NAME (the configured nginx server_name); HTTP_HOST is the client's
	// claim and is kept only as a separate tag. Only the URI PATH is kept (the
	// query string carries tokens/PII).
	claimed := fastcgi.SanitizeLabel(r.Host, fastcgi.MaxHostLen)
	host := fastcgi.SanitizeLabel(r.ServerName, fastcgi.MaxHostLen)
	if host == "" {
		host = claimed
	}
	if host != "" {
		ev.Tags["http_host"] = host
	}
	if claimed != "" {
		ev.Tags["http_host_claimed"] = claimed
	}
	if m := fastcgi.SanitizeMethod(r.Method); m != "" {
		ev.Tags["http_method"] = m
	}
	if u := fastcgi.SanitizePath(r.URI, fastcgi.MaxPathLen); u != "" {
		ev.Tags["http_uri"] = u
	}
	if sc := fastcgi.SanitizeLabel(r.Script, fastcgi.MaxScriptLen); sc != "" {
		ev.Tags["script_filename"] = sc
	}
	ev.Tags["fidelity"] = "coarse"
}

// decodeFCGICtlEvent parses an XH_EV_FCGI_CTL payload:
// rec_type(1) | dir(1) | request_id(2 LE) | flags(1) | have_flags(1) | pad(2).
// rec_type 1 = BEGIN_REQUEST (worker recv), 3 = END_REQUEST (worker send).
// The record is a request-boundary marker only; it carries no request identity.
func decodeFCGICtlEvent(ev *model.Event, b []byte) {
	ev.Tags["kind"] = "fcgi_ctl"
	if len(b) < 8 {
		return
	}
	switch b[0] {
	case 1:
		ev.Tags["fcgi_ctl"] = "begin"
		if b[5] != 0 {
			if b[4]&1 != 0 {
				ev.Tags["fcgi_keep_conn"] = "true"
			} else {
				ev.Tags["fcgi_keep_conn"] = "false"
			}
		}
	case 3:
		ev.Tags["fcgi_ctl"] = "end"
	default:
		return
	}
	ev.Tags["fcgi_request_id"] = strconv.FormatUint(uint64(binary.LittleEndian.Uint16(b[2:4])), 10)
}

// decodeSSLReadEvent parses an XH_EV_SSL_READ payload:
// buf_len(4) | buf[XH_SSL_BUF_MAX=256]. We extract the HTTP
// request line (METHOD PATH HTTP/x) plus a few headers if the
// payload starts with one — the high-signal case for the
// "what URL did this process actually request" forensic view.
func decodeSSLReadEvent(b []byte, ev *model.Event) {
	const bufMax = 256
	if len(b) < 4+bufMax {
		return
	}
	bufLen := binary.LittleEndian.Uint32(b[0:4])
	if bufLen > bufMax {
		bufLen = bufMax
	}
	payload := b[4 : 4+bufLen]
	ev.Tags["ssl_read"] = "true"
	ev.Tags["ssl_read_len"] = fmt.Sprintf("%d", bufLen)
	// Phase TLS-L2: expose the captured plaintext bytes for the
	// opt-in tlsledger consumer. Base64 so the existing tag-as-string
	// schema survives. Bounded by the kernel-side XH_SSL_BUF_MAX (256)
	// so this never adds more than ~360 B per event. The L2 ledger
	// is OFF by default and drops any binary not on its allow list —
	// emitting the tag here is observation-only.
	if bufLen > 0 {
		ev.Tags["payload_b64"] = base64.StdEncoding.EncodeToString(payload)
		// The eBPF SSL_read hook is read-only today; tag direction so
		// future SSL_write capture lands on the same code path.
		if _, ok := ev.Tags["direction"]; !ok {
			ev.Tags["direction"] = "read"
		}
	}

	// HTTP heuristic: first line is "METHOD path HTTP/x.x\r\n"
	// where METHOD is one of GET/POST/PUT/DELETE/HEAD/OPTIONS/
	// PATCH/CONNECT/TRACE.
	nl := bytes.IndexByte(payload, '\n')
	if nl > 0 && nl < 8192 {
		line := string(bytes.TrimRight(payload[:nl], "\r"))
		if isLikelyHTTPRequestLine(line) {
			ev.Tags["http_request_line"] = line
			// Extract Host: header from subsequent headers
			rest := payload[nl+1:]
			if host := extractHTTPHostHeader(rest); host != "" {
				ev.Tags["http_host"] = host
			}
		}
	}
	stampWebRequestID(ev)
}

// stampWebRequestID synthesizes a compact per-request id for a decoded web
// (ssl_read) event from the serving PID + request-line + a per-PID sequence, so
// nginx-tier web roots resolve at request (not vhost) granularity. FNV keeps it
// short and allocation-light; collisions across distinct request-lines are
// astronomically unlikely for identity purposes.
func stampWebRequestID(ev *model.Event) {
	rl := ev.Tags["http_request_line"]
	if rl == "" {
		return
	}
	h := fnv.New64a()
	fmt.Fprintf(h, "%d|%s|%s", ev.PID, ev.Tags["http_host"], rl)
	ev.Tags["request_id"] = "n" + strconv.FormatUint(h.Sum64(), 36)
}

// isLikelyHTTPRequestLine returns true when s looks like a
// well-formed HTTP request line.
func isLikelyHTTPRequestLine(s string) bool {
	for _, m := range []string{
		"GET ", "POST ", "PUT ", "DELETE ", "HEAD ",
		"OPTIONS ", "PATCH ", "CONNECT ", "TRACE ",
	} {
		if strings.HasPrefix(s, m) && strings.Contains(s, " HTTP/") {
			return true
		}
	}
	return false
}

// extractHTTPHostHeader looks for `Host: <value>` in raw HTTP
// header bytes. Returns "" if missing.
func extractHTTPHostHeader(b []byte) string {
	lines := bytes.Split(b, []byte("\r\n"))
	for _, ln := range lines {
		if len(ln) == 0 {
			break
		}
		if bytes.HasPrefix(bytes.ToLower(ln), []byte("host:")) {
			return string(bytes.TrimSpace(ln[5:]))
		}
	}
	return ""
}

// decodeUnshareEvent parses an XH_EV_UNSHARE payload: flags(8).
// We stamp the raw flags + a bitset-decoded list of CLONE_NEW*
// names so CEL rules can filter (e.g. `event.tags["unshare_user"]
// == "true"`).
func decodeUnshareEvent(b []byte, ev *model.Event) {
	if len(b) < 8 {
		return
	}
	flags := binary.LittleEndian.Uint64(b[0:8])
	ev.Tags["unshare_flags"] = fmt.Sprintf("%#x", flags)
	ev.Tags["unshare"] = "true"
	// CLONE_* values from linux/sched.h
	const (
		CLONE_NEWNS     = 0x00020000
		CLONE_NEWUSER   = 0x10000000
		CLONE_NEWPID    = 0x20000000
		CLONE_NEWNET    = 0x40000000
		CLONE_NEWIPC    = 0x08000000
		CLONE_NEWUTS    = 0x04000000
		CLONE_NEWCGROUP = 0x02000000
	)
	if flags&CLONE_NEWNS != 0 {
		ev.Tags["unshare_ns_mount"] = "true"
	}
	if flags&CLONE_NEWUSER != 0 {
		ev.Tags["unshare_ns_user"] = "true"
		ev.Severity = model.SeverityWarn
	}
	if flags&CLONE_NEWPID != 0 {
		ev.Tags["unshare_ns_pid"] = "true"
		ev.Severity = model.SeverityWarn
	}
	if flags&CLONE_NEWNET != 0 {
		ev.Tags["unshare_ns_net"] = "true"
	}
	if flags&CLONE_NEWIPC != 0 {
		ev.Tags["unshare_ns_ipc"] = "true"
	}
	if flags&CLONE_NEWUTS != 0 {
		ev.Tags["unshare_ns_uts"] = "true"
	}
	if flags&CLONE_NEWCGROUP != 0 {
		ev.Tags["unshare_ns_cgroup"] = "true"
	}
}

// decodeCapSetEvent parses an XH_EV_CAP_SET payload:
// effective(8) | permitted(8) | inheritable(8). The values are
// CAP_* bitsets (CAP_LAST_CAP < 64 on modern kernels), stored as
// uint64 in little-endian.
func decodeCapSetEvent(b []byte, ev *model.Event) {
	if len(b) < 24 {
		return
	}
	eff := binary.LittleEndian.Uint64(b[0:8])
	perm := binary.LittleEndian.Uint64(b[8:16])
	inh := binary.LittleEndian.Uint64(b[16:24])
	ev.Tags["cap_effective"] = fmt.Sprintf("%#x", eff)
	ev.Tags["cap_permitted"] = fmt.Sprintf("%#x", perm)
	ev.Tags["cap_inheritable"] = fmt.Sprintf("%#x", inh)
	ev.Tags["capset"] = "true"
}

// decodeRawSockEvent parses an XH_EV_NET_RAW_SOCK payload:
// family (4) | type (4) | protocol (4).
func decodeRawSockEvent(b []byte, ev *model.Event) {
	if len(b) < 12 {
		return
	}
	family := binary.LittleEndian.Uint32(b[0:4])
	typ := binary.LittleEndian.Uint32(b[4:8])
	proto := binary.LittleEndian.Uint32(b[8:12])
	ev.Tags["sock_family"] = fmt.Sprintf("%d", family)
	ev.Tags["sock_type"] = fmt.Sprintf("%d", typ)
	ev.Tags["sock_protocol"] = fmt.Sprintf("%d", proto)
	switch family {
	case 17:
		ev.Tags["family"] = "packet"
	case 2:
		ev.Tags["family"] = "inet"
	case 10:
		ev.Tags["family"] = "inet6"
	}
	switch typ {
	case 3:
		ev.Tags["sock_type_name"] = "raw"
	case 2:
		ev.Tags["sock_type_name"] = "dgram"
	}
	ev.Tags["raw_socket"] = "true"
	ev.Severity = model.SeverityWarn
}

// bpf() command numbers we care about (uapi/linux/bpf.h, stable ABI).
const (
	bpfCmdProgLoad   = 5  // BPF_PROG_LOAD   — load a program (rootkit's first move)
	bpfCmdProgAttach = 8  // BPF_PROG_ATTACH — attach a program to a hook
	bpfCmdBTFLoad    = 18 // BPF_BTF_LOAD    — load BTF (precedes modern PROG_LOAD)
	bpfCmdLinkCreate = 28 // BPF_LINK_CREATE — attach via bpf_link (fentry/lsm/etc.)
)

func decodeBPFSyscall(b []byte, ev *model.Event) {
	if len(b) < 4 {
		return
	}
	cmd := binary.LittleEndian.Uint32(b[0:4])
	ev.Tags["bpf_cmd"] = fmt.Sprintf("%d", cmd)
	ev.Tags["bpf_syscall"] = "true"
	// Surface the security-relevant commands as boolean tags so CEL rules
	// can gate on the dangerous primitive (load/attach) instead of every
	// bpf() call. A bare bpf_syscall fact is ~all-noise (legit users); a
	// PROG_LOAD/ATTACH/LINK_CREATE by a non-allowlisted process is the
	// actual eBPF-malware signal.
	switch cmd {
	case bpfCmdProgLoad:
		ev.Tags["bpf_prog_load"] = "true"
	case bpfCmdProgAttach:
		ev.Tags["bpf_prog_attach"] = "true"
	case bpfCmdLinkCreate:
		ev.Tags["bpf_link_create"] = "true"
	case bpfCmdBTFLoad:
		ev.Tags["bpf_btf_load"] = "true"
	}
}

func decodePtrace(b []byte, ev *model.Event) {
	if len(b) < 8 {
		return
	}
	req := binary.LittleEndian.Uint32(b[0:4])
	target := binary.LittleEndian.Uint32(b[4:8])
	ev.Tags["ptrace_request"] = fmt.Sprintf("%d", req)
	ev.Tags["ptrace_target_pid"] = fmt.Sprintf("%d", target)
	ev.Tags["ptrace_attach"] = "true"
	// Resolve target pid -> comm name so rules can pattern-match
	// against the *target's* identity (e.g., sshd, init, xhelix).
	if target > 0 {
		if comm, err := os.ReadFile("/proc/" + itoa(int(target)) + "/comm"); err == nil {
			ev.Tags["ptrace_target"] = string(bytes.TrimSpace(comm))
		}
	}
}

func decodeMprotect(b []byte, ev *model.Event) {
	if len(b) < 12 {
		return
	}
	addr := binary.LittleEndian.Uint64(b[0:8])
	prot := binary.LittleEndian.Uint32(b[8:12])
	ev.Tags["mprotect_addr"] = fmt.Sprintf("%#x", addr)
	ev.Tags["mprotect_prot"] = fmt.Sprintf("%#x", prot)
	ev.Tags["mprotect_rwx"] = "true"
	ev.Severity = model.SeverityCritical
}

// dnsEventFixed is the fixed part of struct xh_dns_evt after the header:
// sock_id(8) | total_len(4) | local_port(2) | peer_port(2) | peer_addr(16) |
// family(1) | proto(1) | seg0_len(2) | seg1_len(2) | pad(2), then data[512]
// (a query's second iovec segment starts at data[256]).
const (
	dnsEventFixed = 40
	dnsEventData  = 512
	dnsQuerySeg   = 256
)

// decodeDNSEvent projects an XH_EV_DNS_QUERY / XH_EV_DNS_ANSWER payload into
// a typed dnscapture.Record on ev.Raw. Nothing is parsed here beyond the
// fixed layout: DNS parsing and query/response matching are pkg/dnscapture's.
func decodeDNSEvent(b []byte, ev *model.Event, kind EventKind) error {
	if len(b) < dnsEventFixed+dnsEventData {
		return fmt.Errorf("ebpf decode: truncated dns payload (%d bytes)", len(b))
	}
	rec := &dnscapture.Record{
		SockID:    binary.LittleEndian.Uint64(b[0:8]),
		Total:     binary.LittleEndian.Uint32(b[8:12]),
		LocalPort: binary.LittleEndian.Uint16(b[12:14]),
		PeerPort:  binary.LittleEndian.Uint16(b[14:16]),
		Proto:     b[33],
		Comm:      ev.Comm,
		At:        ev.Time,
		Proc:      dnscapture.Process{PID: ev.PID, CGroupID: ev.CGroupID},
	}
	if ki := ev.KernelIdentity; ki != nil {
		rec.Proc.StartBootNS, rec.Proc.PIDNS = ki.StartBootNS, ki.PIDNamespaceID
	}
	addr := b[16:32]
	switch b[32] {
	case 2:
		rec.Peer, rec.PeerKnown = netip.AddrFrom4([4]byte{addr[12], addr[13], addr[14], addr[15]}), true
	case 10:
		var a [16]byte
		copy(a[:], addr)
		rec.Peer, rec.PeerKnown = netip.AddrFrom16(a).Unmap(), true
	}
	seg0 := int(binary.LittleEndian.Uint16(b[34:36]))
	seg1 := int(binary.LittleEndian.Uint16(b[36:38]))
	data := b[dnsEventFixed : dnsEventFixed+dnsEventData]
	if kind == KindDNSQuery {
		rec.Dir = dnscapture.DirQuery
		if seg0 > dnsQuerySeg || seg1 > dnsQuerySeg {
			return fmt.Errorf("ebpf decode: dns query segments %d/%d exceed %d", seg0, seg1, dnsQuerySeg)
		}
		rec.Data = append(append([]byte(nil), data[:seg0]...), data[dnsQuerySeg:dnsQuerySeg+seg1]...)
	} else {
		rec.Dir = dnscapture.DirAnswer
		if seg0 > dnsEventData {
			return fmt.Errorf("ebpf decode: dns answer length %d exceeds %d", seg0, dnsEventData)
		}
		rec.Data = append([]byte(nil), data[:seg0]...)
	}
	ev.Raw = rec
	ev.Tags["protocol"] = "udp"
	if rec.Proto == dnscapture.ProtoTCP {
		ev.Tags["protocol"] = "tcp"
	}
	if rec.PeerKnown {
		ev.Tags["dst_ip"] = rec.Peer.String()
	}
	ev.Tags["dst_port"] = strconv.Itoa(int(rec.PeerPort))
	if rec.LocalPort != 0 {
		ev.Tags["src_port"] = strconv.Itoa(int(rec.LocalPort))
	}
	return nil
}

func nullTerm(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

func sensorForKind(k EventKind) string {
	switch k {
	case KindProcSpawn, KindProcCred:
		return "ebpf.proc"
	case KindProcFork:
		// Distinct sensor on purpose: rules, LOTL scoring and spawn-burst
		// counting key on sensor=="ebpf.proc" and must not see every fork.
		return "ebpf.fork"
	case KindProcExit:
		return "ebpf.exit"
	case KindFileOpen:
		return "ebpf.file"
	case KindNetConnect, KindNetBind, KindNetRawSock, KindNetICMP, KindNetBytes, KindNetClose, KindNetUDPClose, KindNetAccept:
		return "ebpf.net"
	case KindCapSet:
		return "ebpf.cap"
	case KindPivotRoot, KindUnshare:
		return "ebpf.ns"
	case KindCgroupMove:
		return "ebpf.cgroup"
	case KindUnixConnect:
		return "ebpf.unix"
	case KindSSLRead:
		return "ebpf.ssl"
	case KindModLoad:
		return "ebpf.module"
	case KindBPFSyscall:
		return "ebpf.self"
	case KindPtrace, KindMount:
		return "ebpf.proc"
	case KindMprotectRWX, KindCanaryFail:
		return "ebpf.memory"
	case KindProcScrape:
		return "ebpf.procscrape"
	case KindDNSQuery, KindDNSAnswer:
		return "ebpf.dns"
	case KindFileWrite, KindFileTaintHit:
		return "ebpf.filechain"
	}
	return "ebpf"
}

func severityForKind(k EventKind) model.Severity {
	switch k {
	case KindMprotectRWX, KindCanaryFail, KindBPFSyscall:
		return model.SeverityCritical
	case KindProcCred, KindModLoad, KindPtrace, KindMount, KindNetRawSock:
		return model.SeverityWarn
	}
	return model.SeverityNotice
}

// decodeFCGIUnixEvent parses an XH_EV_FCGI_UNIX payload (P2b-F):
// sk(8) peer(8) ino(8) dev(4) side(1) pad(3) clen(4) buf_len(4) buf[<=2048]
// (the kernel emits a 1024-byte or, for long PARAMS, a 2048-byte buffer; only
// buf_len bytes are read, so both sizes decode here).
// side 1 (the worker's accepted socket read a PARAMS record) is decoded exactly
// like a TCP fcgi_request (so the per-request machinery is unchanged) plus the
// socket-pair identity; side 0 (a client wrote BEGIN+PARAMS) becomes kind
// "fcgi_client" carrying the PARAMS-derived edge peer. sk/peer/ino are opaque.
// Only the exact SOCKET-derived PARAMS (REMOTE_ADDR/REMOTE_PORT/SERVER_PORT)
// are read; HTTP_* headers (e.g. X-Forwarded-For) are never consulted.
func decodeFCGIUnixEvent(ev *model.Event, b []byte) {
	const head = 40
	ev.Tags["kind"] = "fcgi_request"
	if len(b) < head {
		return
	}
	sk := binary.LittleEndian.Uint64(b[0:8])
	peer := binary.LittleEndian.Uint64(b[8:16])
	ino := binary.LittleEndian.Uint64(b[16:24])
	dev := binary.LittleEndian.Uint32(b[24:28])
	side := b[28]
	clen := binary.LittleEndian.Uint32(b[32:36])
	rawLen := binary.LittleEndian.Uint32(b[36:40])
	n := int(rawLen &^ 0x80000000)
	data := b[head:]
	if n < len(data) {
		data = data[:n]
	}
	ev.Tags["fcgi_transport"] = "unix"
	ev.Tags["fcgi_sk"] = strconv.FormatUint(sk, 16)
	ev.Tags["fcgi_peer"] = strconv.FormatUint(peer, 16)
	ev.Tags["fcgi_ino"] = strconv.FormatUint(ino, 10)
	ev.Tags["fcgi_dev"] = strconv.FormatUint(uint64(dev), 10)
	ev.Tags["fcgi_clen"] = strconv.FormatUint(uint64(clen), 10)
	// Hash the PARAMS CONTENT only: the worker's recv covers content+padding, the
	// client capture covers content, so both sides hash min(captured, clen).
	hashed := data
	if uint64(len(hashed)) > uint64(clen) {
		hashed = hashed[:clen]
	}
	h := sha256.New()
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], clen)
	h.Write(lb[:])
	h.Write(hashed)
	ev.Tags["fcgi_params_hash"] = hex.EncodeToString(h.Sum(nil))[:32]
	// reuse the TCP decoder on buf_len|buf (identity tags, truncation flag)
	decodeFCGIRequestEvent(ev, b[36:])
	if side != 0 {
		ev.Tags["fcgi_side"] = "server"
		return
	}
	ev.Tags["kind"] = "fcgi_client"
	ev.Tags["fcgi_side"] = "client"
	// ParseParams never returns a name-value pair cut short by the capture, so a
	// REMOTE_ADDR/REMOTE_PORT/SERVER_PORT that did not fit is simply absent
	// (the join then refuses no_remote_tuple): a missing field is never guessed
	// from the ones that survived.
	r, _ := fastcgi.ParseParams(data)
	if a, err := netip.ParseAddr(r.RemoteAddr); err == nil && a.Zone() == "" {
		ev.Tags["fcgi_remote_addr"] = a.Unmap().String()
		if p, err := strconv.ParseUint(r.RemotePort, 10, 16); err == nil && p != 0 {
			ev.Tags["fcgi_remote_port"] = strconv.FormatUint(p, 10)
		}
	}
	if p, err := strconv.ParseUint(r.ServerPort, 10, 16); err == nil && p != 0 {
		ev.Tags["fcgi_server_port"] = strconv.FormatUint(p, 10)
	}
}

// decodeUnixConnectEvent parses an XH_EV_UNIX_CONNECT payload:
// slice u64, len u32, flavor u32 (0 stream connect, 1 datagram), path[108] = the peer's
// bound sun_path. A pathname socket is NUL-terminated; an abstract name starts
// with a NUL byte and is reported as "@name". Nothing is read past len or the
// buffer, and a record too short to hold a name sets no unix tags at all.
func decodeUnixConnectEvent(payload []byte, ev *model.Event) {
	if len(payload) < 17 {
		return
	}
	slice := binary.LittleEndian.Uint64(payload[0:8])
	n := int(binary.LittleEndian.Uint32(payload[8:12]))
	flavor := binary.LittleEndian.Uint32(payload[12:16])
	buf := payload[16:]
	if len(buf) > 108 {
		buf = buf[:108]
	}
	if n > len(buf) {
		n = len(buf)
	}
	buf = buf[:n]
	var path string
	if len(buf) > 0 && buf[0] == 0 {
		path = "@" + string(bytes.TrimRight(buf[1:], "\x00"))
	} else {
		if i := bytes.IndexByte(buf, 0); i >= 0 {
			buf = buf[:i]
		}
		path = string(buf)
	}
	ev.Tags["unix_connect"] = "true"
	ev.Tags["src_slice_id"] = strconv.FormatUint(slice, 10)
	ev.Tags["unix_path"] = path
	if flavor == 1 {
		ev.Tags["unix_flavor"] = "dgram"
	} else {
		ev.Tags["unix_flavor"] = "stream"
	}
}
