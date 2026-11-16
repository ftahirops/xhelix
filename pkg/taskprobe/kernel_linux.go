//go:build linux

package taskprobe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

type kernelBackend struct {
	coll *ebpf.Collection
	link link.Link
}

func bootNS() (uint64, error) {
	var t unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &t); err != nil {
		return 0, err
	}
	return uint64(t.Sec)*1e9 + uint64(t.Nsec), nil
}
func readObject(cfg Config) ([]byte, error) {
	if !filepath.IsAbs(cfg.ObjectPath) || len(cfg.ObjectSHA256) != 64 || cfg.ObjectSHA256 != strings.ToLower(cfg.ObjectSHA256) {
		return nil, fmt.Errorf("absolute object path and independent SHA-256 authority required")
	}
	if _, err := hex.DecodeString(cfg.ObjectSHA256); err != nil {
		return nil, err
	}
	fd, err := unix.Open(cfg.ObjectPath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), cfg.ObjectPath)
	defer file.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Geteuid()) || st.Mode&0022 != 0 {
		return nil, fmt.Errorf("task probe object must be trusted regular daemon-owned nonwritable artifact")
	}
	raw, err := io.ReadAll(io.LimitReader(file, (32<<20)+1))
	if err != nil || len(raw) > 32<<20 {
		return nil, fmt.Errorf("task probe object unreadable or oversized")
	}
	hash := sha256.Sum256(raw)
	if hex.EncodeToString(hash[:]) != cfg.ObjectSHA256 {
		return nil, fmt.Errorf("task probe object digest mismatch")
	}
	return raw, nil
}
func validateSpec(spec *ebpf.CollectionSpec) error {
	if spec == nil || spec.ByteOrder == nil {
		return fmt.Errorf("task probe byte order missing")
	}
	var order [2]byte
	spec.ByteOrder.PutUint16(order[:], 1)
	if binary.NativeEndian.Uint16(order[:]) != 1 {
		return fmt.Errorf("task probe object byte order differs from kernel host")
	}
	if len(spec.Programs) != 1 || spec.Programs["xh_task_probe"] == nil || spec.Programs["xh_task_probe"].Type != ebpf.RawTracepoint || spec.Programs["xh_task_probe"].SectionName != "raw_tracepoint/sys_enter" || len(spec.Maps) != 3 {
		return fmt.Errorf("unexpected task probe program/schema")
	}
	for name, want := range map[string]struct {
		kind              ebpf.MapType
		key, value, count uint32
	}{"xh_probe_targets": {ebpf.Hash, 4, 32, MaxLeases}, "xh_probe_results": {ebpf.Hash, 16, 32, maxResults}, "xh_probe_errors": {ebpf.Array, 4, 8, 1}} {
		m := spec.Maps[name]
		if m == nil || m.Type != want.kind || m.KeySize != want.key || m.ValueSize != want.value || m.MaxEntries != want.count || m.Pinning != ebpf.PinNone || m.Flags != 0 {
			return fmt.Errorf("unexpected task probe map %s", name)
		}
	}
	return nil
}

// Open loads/attaches only when explicitly called by the protected controller.
// Tests do not invoke it on a shared host. No memlock or service settings change.
func Open(ctx context.Context, cfg Config) (*Driver, error) {
	if strconv.IntSize != 64 {
		return nil, fmt.Errorf("64-bit Linux task probe required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || strings.TrimSpace(string(boot)) != cfg.BootID || len(cfg.BootID) != 36 {
		return nil, fmt.Errorf("task probe boot authority mismatch")
	}
	raw, err := readObject(cfg)
	if err != nil {
		return nil, err
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	if err := validateSpec(spec); err != nil {
		return nil, err
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, err
	}
	attached, err := link.AttachRawTracepoint(link.RawTracepointOptions{Name: "sys_enter", Program: coll.Programs["xh_task_probe"]})
	if err != nil {
		coll.Close()
		return nil, err
	}
	d := newDriver(cfg, &kernelBackend{coll: coll, link: attached}, bootNS)
	fail := func(err error) (*Driver, error) { d.Close(); return nil, err }
	at, err := bootNS()
	if err != nil {
		return fail(err)
	}
	testCtx, cancel := context.WithTimeout(ctx, maxLifetime)
	defer cancel()
	watch, err := d.Arm(testCtx, uint32(os.Getpid()), at)
	if err != nil {
		return fail(err)
	}
	// The lookup itself crosses sys_enter after arming. No fabricated identity,
	// proc tick conversion or application-supplied measurement establishes ready.
	sample, err := watch.Sample(testCtx)
	closeErr := watch.Close()
	if err != nil {
		return fail(fmt.Errorf("task probe self-test: %w", err))
	}
	if closeErr != nil {
		return fail(closeErr)
	}
	if sample.PID != uint32(os.Getpid()) || sample.UID != uint32(os.Getuid()) {
		return fail(fmt.Errorf("kernel task probe host coordinate mismatch"))
	}
	return d, nil
}
func (k *kernelBackend) Put(pid uint32, t target) error {
	return k.coll.Maps["xh_probe_targets"].Put(pid, t)
}
func (k *kernelBackend) DeleteTarget(pid uint32) error {
	err := k.coll.Maps["xh_probe_targets"].Delete(pid)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}
func (k *kernelBackend) DeleteResult(t token) error {
	err := k.coll.Maps["xh_probe_results"].Delete(t)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}
func (k *kernelBackend) Lookup(t token) (Snapshot, error) {
	var s Snapshot
	err := k.coll.Maps["xh_probe_results"].Lookup(t, &s)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return Snapshot{}, ErrPending
	}
	return s, err
}
func (k *kernelBackend) Sweep(live map[token]bool) error {
	iterator := k.coll.Maps["xh_probe_results"].Iterate()
	var id token
	var snapshot Snapshot
	seen := 0
	obsolete := []token{}
	// Do not delete the iterator's current key: HASH get-next-key can restart at
	// the first key after deletion and turn bounded maintenance into repeated scans.
	for iterator.Next(&id, &snapshot) {
		seen++
		if seen > maxResults*2 {
			return fmt.Errorf("task probe cleanup iteration failed to converge")
		}
		if !live[id] {
			obsolete = append(obsolete, id)
		}
	}
	if err := iterator.Err(); err != nil {
		return err
	}
	for _, id := range obsolete {
		if err := k.DeleteResult(id); err != nil {
			return err
		}
	}
	return nil
}

func (k *kernelBackend) Errors() (uint64, error) {
	var value uint64
	err := k.coll.Maps["xh_probe_errors"].Lookup(uint32(0), &value)
	return value, err
}
func (k *kernelBackend) Close() error { err := k.link.Close(); k.coll.Close(); return err }
