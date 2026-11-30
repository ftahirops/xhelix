package tracepolicy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateBoundedReviewedHookAndTarget(t *testing.T) {
	p := Policy{Version: SchemaVersion, Hooks: []Hook{{Name: "exec", Type: Tracepoint, Symbol: "sched/sched_process_exec", Arguments: []string{"pid"}, MaxEventsPerSecond: 100}}}
	if err := p.Validate(nil); err != nil {
		t.Fatal(err)
	}
	p.Hooks[0].Arguments = []string{"argv"}
	if err := p.Validate(nil); err == nil {
		t.Fatal("unreviewed argument accepted")
	}
	root := t.TempDir()
	target := filepath.Join(root, "service", "libssl.so")
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.Hooks = []Hook{{Name: "ssl", Type: UProbe, Symbol: "SSL_read", Target: target, MaxEventsPerSecond: 100}}
	if err := p.Validate([]string{root}); err != nil {
		t.Fatal(err)
	}
	if err := p.Validate([]string{t.TempDir()}); err == nil {
		t.Fatal("out-of-scope probe target accepted")
	}
}

func TestUserProbeTargetCannotEscapeAllowlistThroughSymlinks(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	outsideFile := filepath.Join(outside, "libssl.so")
	if err := os.WriteFile(outsideFile, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "libssl.so")
	if err := os.Symlink(outsideFile, link); err != nil {
		t.Fatal(err)
	}
	p := Policy{Version: SchemaVersion, Hooks: []Hook{{Name: "ssl", Type: UProbe, Symbol: "SSL_read", Target: link, MaxEventsPerSecond: 10}}}
	if err := p.Validate([]string{root}); err == nil {
		t.Fatal("symlink escaping the configured probe root was accepted")
	}
}

func TestValidateRejectsUnknownSymbolTypeAndUnboundedRate(t *testing.T) {
	for _, hook := range []Hook{{Name: "bad", Type: Tracepoint, Symbol: "syscalls/sys_enter_execve", MaxEventsPerSecond: 1}, {Name: "bad", Type: "raw", Symbol: "x", MaxEventsPerSecond: 1}, {Name: "bad", Type: Tracepoint, Symbol: "sched/sched_process_exec", MaxEventsPerSecond: MaxEventsPerSecond + 1}} {
		p := Policy{Version: SchemaVersion, Hooks: []Hook{hook}}
		if err := p.Validate(nil); err == nil {
			t.Fatalf("unsafe hook accepted: %+v", hook)
		}
	}
}
