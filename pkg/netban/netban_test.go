package netban

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

type fakeXDP struct {
	added     map[string]bool
	removed   map[string]bool
	addErr    error
	removeErr error
}

func newFake() *fakeXDP {
	return &fakeXDP{added: map[string]bool{}, removed: map[string]bool{}}
}
func (f *fakeXDP) Add(ip net.IP) error {
	if f.addErr != nil {
		return f.addErr
	}
	f.added[ip.String()] = true
	return nil
}
func (f *fakeXDP) Remove(ip net.IP) error {
	if f.removeErr != nil {
		return f.removeErr
	}
	f.removed[ip.String()] = true
	return nil
}
func (f *fakeXDP) List() ([]net.IP, error) {
	out := make([]net.IP, 0, len(f.added))
	for s := range f.added {
		out = append(out, net.ParseIP(s))
	}
	return out, nil
}

func TestBanFlowsToXDP(t *testing.T) {
	x := newFake()
	b := NewBanner(x, false /* nft off in tests */)
	ip := net.ParseIP("198.51.100.5")
	if err := b.Ban(ip, "test", time.Minute); err != nil {
		t.Fatal(err)
	}
	if !x.added["198.51.100.5"] {
		t.Errorf("XDP did not see ban")
	}
	list, _ := b.List()
	if len(list) != 1 {
		t.Errorf("List len = %d, want 1", len(list))
	}
	if err := b.Unban(ip); err != nil {
		t.Fatal(err)
	}
	if !x.removed["198.51.100.5"] {
		t.Errorf("XDP did not see unban")
	}
}

func TestSweepExpiresEntries(t *testing.T) {
	x := newFake()
	b := NewBanner(x, false)
	b.Ban(net.ParseIP("1.2.3.4"), "test", time.Microsecond)
	time.Sleep(2 * time.Millisecond)
	b.Sweep()
	list, _ := b.List()
	if len(list) != 0 {
		t.Errorf("expected expiry to clear; have %d", len(list))
	}
	if !x.removed["1.2.3.4"] {
		t.Error("XDP did not see expiry-driven removal")
	}
}

func TestEnsureNFTVerifiesInstalledSetsAndDropRules(t *testing.T) {
	b := NewBanner(nil, true)
	var calls []string
	b.nftRun = func(_ context.Context, args ...string) ([]byte, error) {
		command := strings.Join(args, " ")
		calls = append(calls, command)
		switch command {
		case "nft list set inet xhelix bad_ips_v4":
			return []byte("set bad_ips_v4 { type ipv4_addr; flags timeout; elements = { }; }"), nil
		case "nft list set inet xhelix bad_ips_v6":
			return []byte("set bad_ips_v6 { type ipv6_addr; flags timeout; elements = { }; }"), nil
		case "nft list chain inet xhelix input":
			return []byte("chain input { type filter hook input priority -10; ip saddr @bad_ips_v4 drop; ip6 saddr @bad_ips_v6 drop; }"), nil
		default:
			return nil, nil
		}
	}
	if err := b.EnsureNFT(context.Background()); err != nil {
		t.Fatalf("ensure nft: %v", err)
	}
	if len(calls) != 9 { // six idempotent adds followed by three independent list readbacks
		t.Fatalf("commands = %d, want 9: %v", len(calls), calls)
	}
}

func TestEnsureNFTIgnoresOnlyExistingObjects(t *testing.T) {
	b := NewBanner(nil, true)
	b.nftRun = func(_ context.Context, args ...string) ([]byte, error) {
		command := strings.Join(args, " ")
		if strings.HasPrefix(command, "nft add ") {
			return []byte("Error: File exists"), errors.New("exit status 1")
		}
		switch command {
		case "nft list set inet xhelix bad_ips_v4":
			return []byte("type ipv4_addr; flags timeout"), nil
		case "nft list set inet xhelix bad_ips_v6":
			return []byte("type ipv6_addr; flags timeout"), nil
		case "nft list chain inet xhelix input":
			return []byte("hook input; ip saddr @bad_ips_v4 drop; ip6 saddr @bad_ips_v6 drop"), nil
		default:
			return nil, errors.New("unexpected command")
		}
	}
	if err := b.EnsureNFT(context.Background()); err != nil {
		t.Fatalf("existing nft objects should be read back and accepted: %v", err)
	}
}

func TestEnsureNFTPropagatesSetupAndReadbackFailures(t *testing.T) {
	setupFailure := errors.New("permission denied")
	b := NewBanner(nil, true)
	b.nftRun = func(_ context.Context, args ...string) ([]byte, error) {
		if strings.Join(args, " ") == "nft add set inet xhelix bad_ips_v4 { type ipv4_addr; flags timeout; }" {
			return []byte("operation not permitted"), setupFailure
		}
		return nil, nil
	}
	if err := b.EnsureNFT(context.Background()); !errors.Is(err, setupFailure) {
		t.Fatalf("setup error was hidden: %v", err)
	}

	b = NewBanner(nil, true)
	b.nftRun = func(_ context.Context, args ...string) ([]byte, error) {
		command := strings.Join(args, " ")
		switch command {
		case "nft list set inet xhelix bad_ips_v4":
			return []byte("type ipv4_addr; flags timeout"), nil
		case "nft list set inet xhelix bad_ips_v6":
			return []byte("type ipv6_addr; flags timeout"), nil
		case "nft list chain inet xhelix input":
			return []byte("hook input; ip saddr @bad_ips_v4 drop"), nil // missing IPv6 enforcement rule
		default:
			return nil, nil
		}
	}
	if err := b.EnsureNFT(context.Background()); err == nil || !strings.Contains(err.Error(), "ip6 saddr @bad_ips_v6 drop") {
		t.Fatalf("incomplete chain readback accepted: %v", err)
	}
}

type allowVeto struct{ allow bool }

func (v allowVeto) AllowAlways(net.IP) bool { return v.allow }

func TestBanRejectsFalseSuccessAndKeepsStateForRetry(t *testing.T) {
	ip := net.ParseIP("198.51.100.8")
	if err := NewBanner(nil, false).Ban(ip, "test", time.Minute); !errors.Is(err, ErrBackendUnavailable) {
		t.Fatalf("missing backend error = %v", err)
	}
	x := newFake()
	b := NewBanner(x, true)
	b.nftRun = func(_ context.Context, args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), "add element") {
			return nil, errors.New("permission denied")
		}
		return nil, nil
	}
	if err := b.Ban(ip, "test", time.Minute); err == nil {
		t.Fatal("expected nft add failure")
	}
	if len(x.added) != 1 {
		t.Fatal("expected XDP add before failed NFT transaction")
	}
	if list, _ := b.List(); len(list) != 0 {
		t.Fatalf("rolled back ban unexpectedly remains listed: %v", list)
	}
	if !x.removed[ip.String()] {
		t.Fatal("failed NFT transaction did not roll back XDP")
	}

	x = newFake()
	x.removeErr = errors.New("rollback failed")
	b = NewBanner(x, true)
	b.nftRun = func(_ context.Context, args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), "add element") {
			return nil, errors.New("permission denied")
		}
		return nil, nil
	}
	if err := b.Ban(ip, "test", time.Minute); err == nil {
		t.Fatal("expected failed rollback to be surfaced")
	}
	if list, _ := b.List(); len(list) != 1 {
		t.Fatalf("failed rollback lost retry state: %v", list)
	}

	x = newFake()
	b = NewBanner(x, false)
	if err := b.Ban(ip, "test", time.Minute); err != nil {
		t.Fatal(err)
	}
	x.removeErr = errors.New("remove failed")
	if err := b.Unban(ip); err == nil {
		t.Fatal("expected unban failure")
	}
	if list, _ := b.List(); len(list) != 1 {
		t.Fatalf("failed removal lost retry state: %v", list)
	}
}

func TestSafetyVetoIsNotReportedAsSuccessfulBan(t *testing.T) {
	b := NewBanner(newFake(), false)
	b.SetSafetyNet(allowVeto{allow: true})
	if err := b.Ban(net.ParseIP("198.51.100.9"), "test", time.Minute); !errors.Is(err, ErrSafetyVetoed) {
		t.Fatalf("safety veto result = %v", err)
	}
}

func TestNftAddRequiresExactElementReadback(t *testing.T) {
	ip := net.ParseIP("198.51.100.18")
	b := NewBanner(nil, true)
	var calls []string
	b.nftRun = func(_ context.Context, args ...string) ([]byte, error) {
		cmd := strings.Join(args, " ")
		calls = append(calls, cmd)
		switch {
		case strings.Contains(cmd, "add element"):
			return nil, nil
		case strings.Contains(cmd, "list set"):
			return []byte("set bad_ips_v4 { elements = { 198.51.100.180 timeout 5m } }"), nil
		case strings.Contains(cmd, "delete element"):
			return nil, nil
		default:
			return nil, errors.New("unexpected nft command")
		}
	}
	if err := b.nftAdd(ip, time.Minute); err == nil {
		t.Fatal("substring address match must not verify target membership")
	}
	if len(calls) != 4 || !strings.Contains(calls[1], "list set") || !strings.Contains(calls[2], "delete element") || !strings.Contains(calls[3], "list set") {
		t.Fatalf("failed readback should trigger cleanup and absence confirmation: %v", calls)
	}
}

func TestBanPublishesEntryOnlyAfterNftMembershipReadback(t *testing.T) {
	ip := net.ParseIP("198.51.100.20")
	b := NewBanner(nil, true)
	var commands []string
	b.nftRun = func(_ context.Context, args ...string) ([]byte, error) {
		cmd := strings.Join(args, " ")
		commands = append(commands, cmd)
		if strings.Contains(cmd, "add element") {
			return nil, nil
		}
		if strings.Contains(cmd, "list set") {
			return []byte("set bad_ips_v4 { elements = { 198.51.100.20 timeout 59s } }"), nil
		}
		return nil, errors.New("unexpected nft command")
	}
	if err := b.Ban(ip, "test", time.Minute); err != nil {
		t.Fatalf("verified ban failed: %v", err)
	}
	if len(commands) != 2 || !strings.Contains(commands[1], "list set") {
		t.Fatalf("ban did not perform independent set membership readback: %v", commands)
	}
	if got, _ := b.List(); len(got) != 1 || got[0] != ip.String() {
		t.Fatalf("verified ban missing from local state: %v", got)
	}
}

func TestNftAddRetainsUncertainEffectWhenRollbackReadbackStillContainsIP(t *testing.T) {
	ip := net.ParseIP("198.51.100.19")
	x := newFake()
	b := NewBanner(x, true)
	setReads := 0
	b.nftRun = func(_ context.Context, args ...string) ([]byte, error) {
		cmd := strings.Join(args, " ")
		switch {
		case strings.Contains(cmd, "add element"):
			return nil, nil
		case strings.Contains(cmd, "list set"):
			setReads++
			if setReads == 1 {
				return []byte("set bad_ips_v4 { elements = { } }"), nil
			}
			return []byte("set bad_ips_v4 { elements = { 198.51.100.19 timeout 1m } }"), nil
		case strings.Contains(cmd, "delete element"):
			return []byte("operation not permitted"), errors.New("permission denied")
		default:
			return nil, errors.New("unexpected nft command")
		}
	}
	err := b.Ban(ip, "test", time.Minute)
	if err == nil || !errors.Is(err, ErrEffectUncertain) {
		t.Fatalf("uncertain post-add state must be surfaced: %v", err)
	}
	if got, _ := b.List(); len(got) != 1 {
		t.Fatalf("uncertain effect was not retained for retry: %v", got)
	}
}

func TestNftDeleteRequiresExactAbsenceReadback(t *testing.T) {
	ip := net.ParseIP("2001:db8::21")
	t.Run("delete command error but absent", func(t *testing.T) {
		b := NewBanner(nil, true)
		var reads int
		b.nftRun = func(_ context.Context, args ...string) ([]byte, error) {
			cmd := strings.Join(args, " ")
			switch {
			case strings.Contains(cmd, "delete element"):
				return []byte("No such file or directory"), errors.New("exit status 1")
			case strings.Contains(cmd, "list set"):
				reads++
				return []byte("set bad_ips_v6 { elements = { 2001:db8::210 timeout 1m } }"), nil
			default:
				return nil, errors.New("unexpected nft command")
			}
		}
		if err := b.nftDel(ip); err != nil {
			t.Fatalf("readback proved exact target absent: %v", err)
		}
		if reads != 1 {
			t.Fatalf("absence readbacks=%d, want 1", reads)
		}
	})
	t.Run("target remains after delete", func(t *testing.T) {
		b := NewBanner(nil, true)
		b.nftRun = func(_ context.Context, args ...string) ([]byte, error) {
			cmd := strings.Join(args, " ")
			if strings.Contains(cmd, "delete element") {
				return nil, nil
			}
			if strings.Contains(cmd, "list set") {
				return []byte("set bad_ips_v6 { elements = { 2001:db8::21 timeout 1m } }"), nil
			}
			return nil, errors.New("unexpected nft command")
		}
		if err := b.nftDel(ip); err == nil || !errors.Is(err, ErrEffectUncertain) {
			t.Fatalf("present element was reported removed: %v", err)
		}
	})
	t.Run("readback unavailable", func(t *testing.T) {
		b := NewBanner(nil, true)
		b.nftRun = func(_ context.Context, args ...string) ([]byte, error) {
			if strings.Contains(strings.Join(args, " "), "delete element") {
				return nil, nil
			}
			return []byte("permission denied"), errors.New("read failed")
		}
		if err := b.nftDel(ip); err == nil || !errors.Is(err, ErrEffectUncertain) {
			t.Fatalf("unverified delete was accepted: %v", err)
		}
	})
}

func TestUnbanRetainsEntryWhenNFTDeleteEffectIsUncertain(t *testing.T) {
	ip := net.ParseIP("198.51.100.22")
	x := newFake()
	b := NewBanner(x, false)
	if err := b.Ban(ip, "test", time.Minute); err != nil {
		t.Fatal(err)
	}
	b.useNFT = true
	b.nftRun = func(_ context.Context, args ...string) ([]byte, error) {
		cmd := strings.Join(args, " ")
		if strings.Contains(cmd, "delete element") {
			return nil, errors.New("timeout")
		}
		if strings.Contains(cmd, "list set") {
			return []byte("set bad_ips_v4 { elements = { 198.51.100.22 timeout 1m } }"), nil
		}
		return nil, errors.New("unexpected nft command")
	}
	if err := b.Unban(ip); err == nil || !errors.Is(err, ErrEffectUncertain) {
		t.Fatalf("uncertain delete was not returned: %v", err)
	}
	if got, _ := b.List(); len(got) != 1 || got[0] != ip.String() {
		t.Fatalf("uncertain active ban lost retry state: %v", got)
	}
}

func TestNftAddDuplicateRequiresVerifiedExistingElement(t *testing.T) {
	ip := net.ParseIP("2001:db8::8")
	b := NewBanner(nil, true)
	b.nftRun = func(_ context.Context, args ...string) ([]byte, error) {
		cmd := strings.Join(args, " ")
		if strings.Contains(cmd, "add element") {
			return []byte("Error: File exists"), errors.New("exit status 1")
		}
		if strings.Contains(cmd, "list set") {
			return []byte("set bad_ips_v6 { elements = { 2001:0db8:0:0:0:0:0:8 timeout 1m } }"), nil
		}
		return nil, errors.New("unexpected nft command")
	}
	if err := b.nftAdd(ip, time.Minute); err != nil {
		t.Fatalf("canonical equivalent IPv6 address should verify: %v", err)
	}
}

func TestNftAddCommandErrorCanSucceedOnlyAfterMembershipReadback(t *testing.T) {
	ip := net.ParseIP("198.51.100.21")
	b := NewBanner(nil, true)
	b.nftRun = func(_ context.Context, args ...string) ([]byte, error) {
		cmd := strings.Join(args, " ")
		if strings.Contains(cmd, "add element") {
			return []byte("command timed out after kernel update"), errors.New("deadline exceeded")
		}
		if strings.Contains(cmd, "list set") {
			return []byte("set bad_ips_v4 { elements = { 198.51.100.21 timeout 50s } }"), nil
		}
		return nil, errors.New("unexpected nft command")
	}
	if err := b.nftAdd(ip, time.Minute); err != nil {
		t.Fatalf("applied effect must be accepted only after readback confirms it: %v", err)
	}
}
