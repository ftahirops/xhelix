package ebpf

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The bind tracepoint used to emit every net_bind with port 0 and family 0
// (found on a real VM, 2026-12-24): a server's learned listen item was
// "listen:tcp:0", which compiles to no enforceable listen entry, so an armed
// server workload could not bind at all. The program must read the port from
// bind()'s user sockaddr. There is no BPF runtime in unit tests, so this guards
// the C source; the real-kernel proof is the VM run recorded with the fix.
func TestBindTracepointReadsThePortFromTheSockaddr(t *testing.T) {
	raw, err := os.ReadFile("progs/all.bpf.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	i := strings.Index(src, `SEC("tp/syscalls/sys_enter_bind")`)
	if i < 0 {
		t.Fatal("tp_sys_enter_bind not found")
	}
	body := src[i:]
	if j := strings.Index(body[10:], "\nSEC("); j > 0 {
		body = body[:j+10]
	}
	for _, want := range []string{`ctx->args[1]`, `bpf_probe_read_user`, `e->dport = bpf_ntohs(`} {
		if !strings.Contains(body, want) {
			t.Errorf("tp_sys_enter_bind does not contain %q: bind ports would be reported as 0 again", want)
		}
	}
	if regexp.MustCompile(`(?m)^\s*e->dport\s*=\s*0;\s*$`).FindString(body) == "" {
		t.Error("expected the explicit zero default (a failed read must keep port 0, never garbage)")
	}
}
