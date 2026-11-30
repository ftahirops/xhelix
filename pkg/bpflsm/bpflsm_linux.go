//go:build linux

package bpflsm

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

type kernelEnforcementCounters struct {
	ExecAllowed   uint64
	ExecDenied    uint64
	SocketAllowed uint64
	SocketDenied  uint64
}

func readEnforcementCounters(m *ebpf.Map) (EnforcementCounters, error) {
	if m == nil {
		return EnforcementCounters{}, fmt.Errorf("stats map unavailable")
	}
	var perCPU []kernelEnforcementCounters
	zero := uint32(0)
	if err := m.Lookup(&zero, &perCPU); err != nil {
		return EnforcementCounters{}, err
	}
	return sumEnforcementCounters(perCPU), nil
}

func sumEnforcementCounters(values []kernelEnforcementCounters) EnforcementCounters {
	var total EnforcementCounters
	for _, value := range values {
		total.ExecAllowed += value.ExecAllowed
		total.ExecDenied += value.ExecDenied
		total.SocketAllowed += value.SocketAllowed
		total.SocketDenied += value.SocketDenied
	}
	return total
}

// loadAndAttach is the Linux-side BPF-LSM load + attach. Called from
// Apply when Probe() returned true + mode is Load or Enforce.
//
// progPath is the path to a compiled BPF object containing the
// xh_lsm_bprm_check program (built from sensors/ebpf/progs/bpflsm.bpf.c
// via `make ebpf-lsm` — see Makefile).
//
// In ModeLoad we load the program but don't attach. Useful to verify
// the program compiles + loads against the host kernel BTF before
// switching to enforce.
//
// In ModeEnforce we additionally call link.AttachLSM to bind it to
// the security_bprm_check hook. After this returns, every subsequent
// execve on the host goes through the deny map check.
func loadAndAttach(progPath string, mode Mode, log *slog.Logger) (*Loader, error) {
	if _, err := os.Stat(progPath); err != nil {
		return nil, fmt.Errorf("bpflsm: program object missing at %s: %w "+
			"(build with `make ebpf-lsm`)", progPath, err)
	}

	spec, err := ebpf.LoadCollectionSpec(progPath)
	if err != nil {
		return nil, fmt.Errorf("bpflsm: load spec: %w", err)
	}
	if err := validateLSMObjectABI(spec); err != nil {
		return nil, err
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("bpflsm: NewCollection: %w", err)
	}

	denyMap := coll.Maps["xh_bpflsm_deny_paths"]
	if denyMap == nil {
		coll.Close()
		return nil, fmt.Errorf("bpflsm: program missing xh_bpflsm_deny_paths map")
	}

	prog := coll.Programs["xh_lsm_bprm_check"]
	if prog == nil {
		coll.Close()
		return nil, fmt.Errorf("bpflsm: program missing xh_lsm_bprm_check function")
	}

	loader := &Loader{
		mode:    mode,
		log:     log,
		closer:  func() error { coll.Close(); return nil },
		updater: makeDenyUpdater(denyMap),
		remover: makeDenyRemover(denyMap),
		status: Status{
			Exec:          HookStatus{Loaded: true},
			SocketConnect: HookStatus{Reason: "socket_connect program unavailable in object"},
		},
	}
	loader.status.SocketConnect.Loaded = coll.Programs["xh_lsm_socket_connect"] != nil
	// LPM prefix trie is optional — present only in objects built after the
	// prefix-deny feature. Absence degrades gracefully to exact-match only.
	if prefixMap := coll.Maps["xh_bpflsm_deny_prefix"]; prefixMap != nil {
		loader.prefixUpdater = makePrefixUpdater(prefixMap)
	}
	// Destination deny maps are optional for backward compatibility with old
	// objects. Expose each family separately; a socket hook alone does not
	// imply that either address family can be denied.
	ipv4Map := coll.Maps["xh_bpflsm_deny_ips"]
	ipv6Map := coll.Maps["xh_bpflsm_deny_ipv6"]
	loader.status.IPv4DenyMap = ipv4Map != nil
	loader.status.IPv6DenyMap = ipv6Map != nil
	if ipv4Map != nil || ipv6Map != nil {
		loader.ipUpdater = makeIPUpdater(ipv4Map, ipv6Map)
	}
	loader.statsReader = func() (EnforcementCounters, error) {
		return readEnforcementCounters(coll.Maps["xh_bpflsm_stats"])
	}

	if mode == ModeLoad {
		if log != nil {
			log.Info("bpflsm: program loaded (mode=load-only, NOT attached)",
				"exec_loaded", loader.status.Exec.Loaded,
				"socket_connect_loaded", loader.status.SocketConnect.Loaded,
				"map", "xh_bpflsm_deny_paths")
		}
		return loader, nil
	}

	// ModeEnforce — attach the exec-deny hook.
	lsmLink, err := link.AttachLSM(link.LSMOptions{Program: prog})
	if err != nil {
		coll.Close()
		return nil, fmt.Errorf("bpflsm: AttachLSM bprm_check: %w", err)
	}
	origCloser := loader.closer
	loader.closer = func() error {
		_ = lsmLink.Close()
		return origCloser()
	}

	// Attach the socket-connect egress-deny hook too, if present. Optional so
	// an older object still enforces exec-deny.
	attachOptionalSocketHook(loader, coll.Programs["xh_lsm_socket_connect"], func(program *ebpf.Program) (link.Link, error) {
		return link.AttachLSM(link.LSMOptions{Program: program})
	}, log)
	loader.status.Exec.Attached = true

	if log != nil {
		log.Info("bpflsm: ENFORCE mode active",
			"exec_attached", loader.status.Exec.Attached,
			"socket_connect_attached", loader.status.SocketConnect.Attached,
			"socket_connect_reason", loader.status.SocketConnect.Reason,
			"ipv4_deny_map", loader.status.IPv4DenyMap,
			"ipv6_deny_map", loader.status.IPv6DenyMap)
	}
	return loader, nil
}

// attachOptionalSocketHook keeps exec enforcement truthful when socket-connect
// attachment fails. The injectable attach function makes this partial-kernel
// failure path deterministic in tests without mutating a host kernel.
func attachOptionalSocketHook(loader *Loader, program *ebpf.Program, attach func(*ebpf.Program) (link.Link, error), log *slog.Logger) {
	if loader == nil {
		return
	}
	if program == nil {
		loader.status.SocketConnect = HookStatus{Reason: "socket_connect program unavailable in object"}
		return
	}
	scLink, err := attach(program)
	if err != nil {
		loader.status.SocketConnect = HookStatus{Loaded: true, Reason: fmt.Sprintf("attach failed: %v", err)}
		if log != nil {
			log.Warn("bpflsm: socket_connect attach failed; exec-deny still active", "err", err)
		}
		return
	}
	loader.status.SocketConnect = HookStatus{Loaded: true, Attached: true}
	prevCloser := loader.closer
	loader.closer = func() error { closeErr := scLink.Close(); return errors.Join(closeErr, prevCloser()) }
}

// validateLSMObjectABI rejects stale map layouts before creating kernel maps
// or allowing an operator to believe a family-specific deny entry is usable.
func validateLSMObjectABI(spec *ebpf.CollectionSpec) error {
	if spec == nil {
		return fmt.Errorf("bpflsm: empty object spec")
	}
	denyPaths := spec.Maps["xh_bpflsm_deny_paths"]
	if denyPaths == nil || denyPaths.Type != ebpf.Hash || denyPaths.KeySize != 256 || denyPaths.ValueSize != 4 {
		return fmt.Errorf("bpflsm: object ABI requires xh_bpflsm_deny_paths hash (key=256,value=4); rebuild xhelix-lsm.o")
	}
	stats := spec.Maps["xh_bpflsm_stats"]
	if stats == nil || stats.Type != ebpf.PerCPUArray || stats.KeySize != 4 || stats.ValueSize != 32 || stats.MaxEntries < 1 {
		return fmt.Errorf("bpflsm: object ABI requires xh_bpflsm_stats per-CPU array (key=4,value=32,entries>=1); rebuild xhelix-lsm.o")
	}
	execProgram := spec.Programs["xh_lsm_bprm_check"]
	if execProgram == nil || execProgram.Type != ebpf.LSM {
		return fmt.Errorf("bpflsm: object ABI requires LSM program xh_lsm_bprm_check; rebuild xhelix-lsm.o")
	}
	if socketProgram := spec.Programs["xh_lsm_socket_connect"]; socketProgram != nil {
		if socketProgram.Type != ebpf.LSM {
			return fmt.Errorf("bpflsm: object ABI xh_lsm_socket_connect is not an LSM program")
		}
		if m := spec.Maps["xh_bpflsm_deny_ips"]; m == nil || m.Type != ebpf.Hash || m.KeySize != 4 || m.ValueSize != 4 {
			return fmt.Errorf("bpflsm: object ABI socket_connect requires IPv4 deny hash (key=4,value=4)")
		}
	}
	if m := spec.Maps["xh_bpflsm_deny_ipv6"]; m != nil && (m.Type != ebpf.Hash || m.KeySize != 16 || m.ValueSize != 4) {
		return fmt.Errorf("bpflsm: object ABI IPv6 deny map must be hash (key=16,value=4)")
	}
	return nil
}

// makeIPUpdater returns a closure that updates the address-family-specific
// socket-connect deny map. Both keys are raw network-order address bytes.
func makeIPUpdater(v4Map, v6Map *ebpf.Map) func(string) error {
	return func(ip string) error {
		key, isIPv4, err := parseIPMapKey(ip)
		if err != nil {
			return err
		}
		if isIPv4 {
			if v4Map == nil {
				return fmt.Errorf("bpflsm: IPv4 destination deny map unavailable")
			}
			if err := v4Map.Update(key, uint32(1), ebpf.UpdateAny); err != nil {
				return fmt.Errorf("bpflsm: IPv4 map update %q: %w", ip, err)
			}
			return nil
		}
		if v6Map == nil {
			return fmt.Errorf("bpflsm: IPv6 destination deny map unavailable")
		}
		if err := v6Map.Update(key, uint32(1), ebpf.UpdateAny); err != nil {
			return fmt.Errorf("bpflsm: IPv6 map update %q: %w", ip, err)
		}
		return nil
	}
}

// parseIPMapKey returns address bytes in network order and identifies the
// corresponding BPF map. IPv4-mapped IPv6 strings use the IPv4 map because
// net.ParseIP.To4 canonicalizes them to their four-byte address.
func parseIPMapKey(ip string) ([]byte, bool, error) {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return nil, false, fmt.Errorf("bpflsm: deny ip %q is not a valid address", ip)
	}
	if v4 := parsed.To4(); v4 != nil {
		return []byte{v4[0], v4[1], v4[2], v4[3]}, true, nil
	}
	if v6 := parsed.To16(); v6 != nil {
		return []byte(v6), false, nil
	}
	return nil, false, fmt.Errorf("bpflsm: deny ip %q has invalid address encoding", ip)
}

// makeDenyUpdater returns a closure that adds path strings to the
// deny map. Path is NUL-padded to XH_LSM_PATH_MAX (256) to match the
// kernel-side key layout.
func makeDenyUpdater(m *ebpf.Map) func(string) error {
	return func(path string) error {
		const keySize = 256
		if len(path) >= keySize {
			return fmt.Errorf("bpflsm: deny path too long (%d, max %d)", len(path), keySize-1)
		}
		key := make([]byte, keySize)
		copy(key, path)
		val := uint32(1) // 1 = deny
		if err := m.Update(key, val, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("bpflsm: map update %q: %w", path, err)
		}
		return nil
	}
}

// makePrefixUpdater returns a closure that inserts a path prefix into the LPM
// deny trie. The key layout mirrors the C struct xh_lpm_key: a native-endian
// u32 prefixlen (in bits) followed by a 256-byte NUL-padded path. prefixlen =
// len(prefix)*8 so the trie matches any path beginning with `prefix`.
func makePrefixUpdater(m *ebpf.Map) func(string) error {
	type lpmKey struct {
		PrefixLen uint32
		Data      [256]byte
	}
	return func(prefix string) error {
		if len(prefix) == 0 || len(prefix) >= 256 {
			return fmt.Errorf("bpflsm: deny prefix length invalid (%d, want 1..255)", len(prefix))
		}
		var k lpmKey
		k.PrefixLen = uint32(len(prefix) * 8)
		copy(k.Data[:], prefix)
		if err := m.Update(&k, uint32(1), ebpf.UpdateAny); err != nil {
			return fmt.Errorf("bpflsm: prefix map update %q: %w", prefix, err)
		}
		return nil
	}
}

func makeDenyRemover(m *ebpf.Map) func(string) error {
	return func(path string) error {
		const keySize = 256
		if len(path) >= keySize {
			return fmt.Errorf("bpflsm: path too long (%d)", len(path))
		}
		key := make([]byte, keySize)
		copy(key, path)
		if err := m.Delete(key); err != nil {
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				return nil
			}
			return fmt.Errorf("bpflsm: map delete %q: %w", path, err)
		}
		return nil
	}
}
