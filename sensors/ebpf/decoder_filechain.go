package ebpf

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"

	"github.com/xhelix/xhelix/pkg/model"
)

// Written-inode entry flag bits (mirror XH_FC_F_* in all.bpf.c).
const (
	FCFlagRewritten     = 0x01
	FCFlagChmodX        = 0x02
	FCFlagWriterUnknown = 0x04
	FCFlagExecAtWrite   = 0x08
	FCFlagMultiWriter   = 0x10
)

// FCFlagNames renders the entry flag bits as a stable comma-joined token list.
func FCFlagNames(f uint32) string {
	var out []string
	for _, x := range []struct {
		bit  uint32
		name string
	}{{FCFlagRewritten, "rewritten"}, {FCFlagChmodX, "chmod_x"}, {FCFlagWriterUnknown, "writer_unknown"},
		{FCFlagExecAtWrite, "exec_at_write"}, {FCFlagMultiWriter, "multi_writer"}} {
		if f&x.bit != 0 {
			out = append(out, x.name)
		}
	}
	return strings.Join(out, ",")
}

func u64s(v uint64) string { return strconv.FormatUint(v, 10) }
func u32s(v uint32) string { return strconv.FormatUint(uint64(v), 10) }

// Wire sizes after the extended header (struct xh_fc_write_evt / xh_fc_hit_evt).
const (
	fcWritePayload = 48
	fcHitPayload   = 96 + 256
)

// decodeFileWriteEvent parses XH_EV_FILE_WRITE. The header names the WRITER (or
// the chmod-er when fc_op=chmod). No path is carried: the record identifies the
// file only by (dev, ino, generation).
//
//	ino(8) dev(4) gen(4) first_write_ns(8) last_write_ns(8) flags(4) op(4) class(4) pad(4)
func decodeFileWriteEvent(ev *model.Event, b []byte) error {
	if len(b) < fcWritePayload {
		return fmt.Errorf("ebpf decode: file_write payload %d < %d", len(b), fcWritePayload)
	}
	ev.Tags["fc_ino"] = u64s(binary.LittleEndian.Uint64(b[0:8]))
	ev.Tags["fc_dev"] = u32s(binary.LittleEndian.Uint32(b[8:12]))
	ev.Tags["fc_gen"] = u32s(binary.LittleEndian.Uint32(b[12:16]))
	ev.Tags["fc_first_write_ns"] = u64s(binary.LittleEndian.Uint64(b[16:24]))
	ev.Tags["fc_last_write_ns"] = u64s(binary.LittleEndian.Uint64(b[24:32]))
	ev.Tags["fc_flags"] = FCFlagNames(binary.LittleEndian.Uint32(b[32:36]))
	switch binary.LittleEndian.Uint32(b[36:40]) {
	case 2:
		ev.Tags["fc_op"] = "chmod"
	case 3:
		// per-writer insert budget exceeded: the header names the flooder
		ev.Tags["fc_op"] = "write_flood"
	default:
		ev.Tags["fc_op"] = "write"
	}
	ev.Tags["fc_class"] = u32s(binary.LittleEndian.Uint32(b[40:44]))
	return nil
}

// decodeFileTaintHitEvent parses XH_EV_FILE_TAINT_HIT. The header names the
// READER/EXECUTOR; the payload carries the recorded writer's kernel identity.
//
//	ino(8) dev(4) gen(4) first_ns(8) last_ns(8) writer_start(8) writer_cgroup(8)
//	chmod_start(8) writer_pid(4) writer_pidns(4) chmod_pid(4) chmod_pidns(4)
//	flags(4) op(4) class(4) pad(4) now_ns(8) path(256)
func decodeFileTaintHitEvent(ev *model.Event, b []byte) error {
	if len(b) < fcHitPayload {
		return fmt.Errorf("ebpf decode: file_taint_hit payload %d < %d", len(b), fcHitPayload)
	}
	le := binary.LittleEndian
	ev.Tags["fc_ino"] = u64s(le.Uint64(b[0:8]))
	ev.Tags["fc_dev"] = u32s(le.Uint32(b[8:12]))
	ev.Tags["fc_gen"] = u32s(le.Uint32(b[12:16]))
	ev.Tags["fc_first_write_ns"] = u64s(le.Uint64(b[16:24]))
	ev.Tags["fc_last_write_ns"] = u64s(le.Uint64(b[24:32]))
	ev.Tags["fc_writer_start"] = u64s(le.Uint64(b[32:40]))
	ev.Tags["fc_writer_cgroup"] = u64s(le.Uint64(b[40:48]))
	ev.Tags["fc_chmod_start"] = u64s(le.Uint64(b[48:56]))
	ev.Tags["fc_writer_pid"] = u32s(le.Uint32(b[56:60]))
	ev.Tags["fc_writer_pidns"] = u32s(le.Uint32(b[60:64]))
	ev.Tags["fc_chmod_pid"] = u32s(le.Uint32(b[64:68]))
	ev.Tags["fc_chmod_pidns"] = u32s(le.Uint32(b[68:72]))
	ev.Tags["fc_flags"] = FCFlagNames(le.Uint32(b[72:76]))
	switch le.Uint32(b[76:80]) {
	case 0:
		ev.Tags["fc_op"] = "exec_open"
	case 2:
		ev.Tags["fc_op"] = "mmap_exec"
	default:
		ev.Tags["fc_op"] = "read_open"
	}
	ev.Tags["fc_class"] = u32s(le.Uint32(b[80:84]))
	ev.Tags["fc_now_ns"] = u64s(le.Uint64(b[88:96]))
	if p := nullTerm(b[96:fcHitPayload]); p != "" {
		ev.Tags["path"] = p
	}
	return nil
}
