package bpflsm

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

func TestValidateLSMObjectABI(t *testing.T) {
	valid := &ebpf.CollectionSpec{
		Maps: map[string]*ebpf.MapSpec{
			"xh_bpflsm_deny_paths": {Type: ebpf.Hash, KeySize: 256, ValueSize: 4},
			"xh_bpflsm_stats":      {Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: 32, MaxEntries: 1},
			"xh_bpflsm_deny_ips":   {Type: ebpf.Hash, KeySize: 4, ValueSize: 4},
			"xh_bpflsm_deny_ipv6":  {Type: ebpf.Hash, KeySize: 16, ValueSize: 4},
		},
		Programs: map[string]*ebpf.ProgramSpec{
			"xh_lsm_bprm_check":     {Type: ebpf.LSM},
			"xh_lsm_socket_connect": {Type: ebpf.LSM},
		},
	}
	if err := validateLSMObjectABI(valid); err != nil {
		t.Fatalf("valid LSM object rejected: %v", err)
	}

	badIPv6 := *valid
	badIPv6.Maps = map[string]*ebpf.MapSpec{
		"xh_bpflsm_deny_paths": {Type: ebpf.Hash, KeySize: 256, ValueSize: 4},
		"xh_bpflsm_stats":      {Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: 32, MaxEntries: 1},
		"xh_bpflsm_deny_ips":   {Type: ebpf.Hash, KeySize: 4, ValueSize: 4},
		"xh_bpflsm_deny_ipv6":  {Type: ebpf.Hash, KeySize: 4, ValueSize: 4},
	}
	if err := validateLSMObjectABI(&badIPv6); err == nil || !strings.Contains(err.Error(), "IPv6 deny map") {
		t.Fatalf("wrong IPv6 key size was not rejected: %v", err)
	}

	badSocket := *valid
	badSocket.Maps = map[string]*ebpf.MapSpec{
		"xh_bpflsm_deny_paths": {Type: ebpf.Hash, KeySize: 256, ValueSize: 4},
		"xh_bpflsm_stats":      {Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: 32, MaxEntries: 1},
		"xh_bpflsm_deny_ips":   {Type: ebpf.Hash, KeySize: 16, ValueSize: 4},
	}
	if err := validateLSMObjectABI(&badSocket); err == nil || !strings.Contains(err.Error(), "IPv4 deny hash") {
		t.Fatalf("wrong IPv4 key size was not rejected: %v", err)
	}
}

func TestValidateBuiltLSMObjectABIWhenAvailable(t *testing.T) {
	path := filepath.Join("..", "..", "dist", "bpf", "xhelix-lsm.o")
	if _, err := os.Stat(path); err != nil {
		t.Skip("fresh LSM object is not present; run make ebpf to exercise the artifact contract")
	}
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		t.Fatalf("load freshly built LSM object: %v", err)
	}
	if err := validateLSMObjectABI(spec); err != nil {
		t.Fatalf("freshly built LSM object violates runtime ABI: %v", err)
	}
}

func TestParseMode(t *testing.T) {
	cases := map[string]Mode{
		"":          ModeOff,
		"off":       ModeOff,
		"junk":      ModeOff,
		"load":      ModeLoad,
		"load-only": ModeLoad,
		"audit":     ModeLoad,
		"preview":   ModeLoad,
		"enforce":   ModeEnforce,
	}
	for in, want := range cases {
		if got := ParseMode(in); got != want {
			t.Errorf("ParseMode(%q)=%v want %v", in, got, want)
		}
	}
}

func TestPerCPUEnforcementCountersAreSummed(t *testing.T) {
	got := sumEnforcementCounters([]kernelEnforcementCounters{
		{ExecAllowed: 2, ExecDenied: 1, SocketAllowed: 5, SocketDenied: 3},
		{ExecAllowed: 7, ExecDenied: 4, SocketAllowed: 11, SocketDenied: 6},
	})
	want := EnforcementCounters{ExecAllowed: 9, ExecDenied: 5, SocketAllowed: 16, SocketDenied: 9}
	if got != want {
		t.Fatalf("summed counters = %+v, want %+v", got, want)
	}
}

func TestStatusExposesKernelCountersOnlyWhenReadable(t *testing.T) {
	l := &Loader{mode: ModeEnforce, status: Status{Exec: HookStatus{Loaded: true, Attached: true}}}
	if got := l.Status(); got.CountersKnown {
		t.Fatal("status inferred counters without a reader")
	}
	l.statsReader = func() (EnforcementCounters, error) {
		return EnforcementCounters{ExecDenied: 3, SocketDenied: 2}, nil
	}
	got := l.Status()
	if !got.CountersKnown || got.Counters.ExecDenied != 3 || got.Counters.SocketDenied != 2 {
		t.Fatalf("kernel outcomes missing from status: %+v", got)
	}
}

func TestModeString(t *testing.T) {
	cases := map[Mode]string{
		ModeOff:     "off",
		ModeLoad:    "load-only",
		ModeEnforce: "enforce",
	}
	for m, want := range cases {
		if got := m.String(); got != want {
			t.Errorf("Mode(%d).String()=%q want %q", int(m), got, want)
		}
	}
}

func TestStatusDoesNotInferOptionalSocketEnforcement(t *testing.T) {
	l := &Loader{mode: ModeEnforce, status: Status{
		Exec:          HookStatus{Loaded: true, Attached: true},
		SocketConnect: HookStatus{Loaded: true, Attached: false, Reason: "attach failed: simulated kernel rejection"},
	}}
	got := l.Status()
	if got.Mode != "enforce" || !got.Exec.Attached || !got.SocketConnect.Loaded || got.SocketConnect.Attached || got.SocketConnect.Reason == "" {
		t.Fatalf("status inferred optional socket enforcement from mode: %+v", got)
	}
}

func TestSocketAttachFailureKeepsIndependentUnavailableStatus(t *testing.T) {
	loader := &Loader{mode: ModeEnforce, status: Status{Exec: HookStatus{Loaded: true, Attached: true}, SocketConnect: HookStatus{Loaded: true}}}
	attachOptionalSocketHook(loader, &ebpf.Program{}, func(*ebpf.Program) (link.Link, error) { return nil, errors.New("simulated unsupported hook") }, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	status := loader.Status()
	if !status.Exec.Attached || !status.SocketConnect.Loaded || status.SocketConnect.Attached || !strings.Contains(status.SocketConnect.Reason, "simulated unsupported hook") {
		t.Fatalf("optional hook failure reported incorrectly: %+v", status)
	}
}

func TestParseIPMapKey(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		want    []byte
		wantV4  bool
		wantErr bool
	}{
		{name: "ipv4", input: "192.0.2.9", want: []byte{192, 0, 2, 9}, wantV4: true},
		{name: "ipv6", input: "2001:db8::9", want: []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9}},
		{name: "mapped ipv4", input: "::ffff:192.0.2.9", want: []byte{192, 0, 2, 9}, wantV4: true},
		{name: "invalid", input: "bad-address", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, gotV4, err := parseIPMapKey(tc.input)
			if (err != nil) != tc.wantErr {
				t.Fatalf("parseIPMapKey error = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			if gotV4 != tc.wantV4 {
				t.Errorf("IPv4 map = %v, want %v", gotV4, tc.wantV4)
			}
			if !bytes.Equal(got, tc.want) {
				t.Errorf("key = %x, want %x", got, tc.want)
			}
		})
	}
}

func TestApply_OffIsNoop(t *testing.T) {
	loader, err := Apply("/nonexistent/path.o", ModeOff, nil)
	if err != nil {
		t.Errorf("ModeOff Apply should be no-op, got: %v", err)
	}
	if loader != nil {
		t.Errorf("ModeOff Apply should return nil loader")
	}
}

// TestApply_ModeLoadRequiresKernelBPFLSM verifies that on a host where
// BPF-LSM is not in the active LSM chain, Apply refuses to load and
// emits the operator-actionable grub-update hint.
func TestApply_ModeLoadRequiresKernelBPFLSM(t *testing.T) {
	active, err := Probe()
	if err != nil {
		// securityfs unmounted — uncommon. Skip the test rather than
		// fail spuriously.
		t.Skipf("kernel lsm probe unavailable: %v", err)
	}
	if active {
		t.Skip("BPF-LSM is active on this kernel; Apply would succeed — skip the refusal-path test")
	}
	_, err = Apply("/nonexistent/path.o", ModeLoad, nil)
	if err == nil {
		t.Fatal("expected refusal when BPF-LSM not in LSM chain")
	}
	if !strings.Contains(err.Error(), "REFUSING") {
		t.Errorf("error should explicitly REFUSE, got: %v", err)
	}
	if !strings.Contains(err.Error(), "grub") {
		t.Errorf("error should reference grub for operator-action, got: %v", err)
	}
}
