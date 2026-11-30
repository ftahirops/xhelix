package ebpf

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

// spawnPayloadAudit is the current exec payload: filename(256) + 3 flags +
// audit_loginuid + audit_sessionid (xh_proc_spawn, P2b-D).
func spawnPayloadAudit(image string, loginuid, sid uint32) []byte {
	p := make([]byte, 256+12+8)
	copy(p, image)
	binary.LittleEndian.PutUint32(p[268:272], loginuid)
	binary.LittleEndian.PutUint32(p[272:276], sid)
	return p
}

func forkPayloadAudit(loginuid, sid uint32) []byte {
	var b bytes.Buffer
	b.Write(forkPayload(101, 5, 8_000, 43))
	binary.Write(&b, binary.LittleEndian, uint32(0)) // real_ppid 0: plain fork
	binary.Write(&b, binary.LittleEndian, uint32(0))
	binary.Write(&b, binary.LittleEndian, uint64(0))
	binary.Write(&b, binary.LittleEndian, loginuid)
	binary.Write(&b, binary.LittleEndian, sid)
	return b.Bytes()
}

func trusted(ev model.Event) *model.KernelIdentity {
	ev.KernelIdentity.Observed = true // the backend, never the decoder, sets this
	return ev.KernelIdentity
}

func TestDecodeExecCarriesAuditSession(t *testing.T) {
	h := v3Hdr{kind: KindProcSpawn, pid: 200, ppid: 100, cgroup: 7, start: 5_000, event: 9_000, parentStart: 1_000, pidns: 4, parentPidns: 4, comm: "bash"}
	ev, err := Decode(h.bytes(spawnPayloadAudit("/bin/bash", 1001, 42)))
	if err != nil {
		t.Fatal(err)
	}
	k := trusted(ev)
	l, s, ok := k.AuditSession()
	if !ok || l != 1001 || s != 42 || ev.Image != "/bin/bash" {
		t.Fatalf("audit session: ok=%v %d/%d image=%q ki=%+v", ok, l, s, ev.Image, k)
	}
}

// An older object's exec record ends at the stdout flag (+ struct padding):
// no audit fields, and nothing may be invented from the padding bytes.
func TestDecodeExecFromOldObjectHasNoAuditSession(t *testing.T) {
	h := v3Hdr{kind: KindProcSpawn, pid: 200, ppid: 100, cgroup: 7, start: 5_000, event: 9_000, parentStart: 1_000, pidns: 4, parentPidns: 4, comm: "bash"}
	old := spawnPayload("/bin/bash")          // 268 bytes
	old = append(old, 0xAA, 0xBB, 0xCC, 0xDD) // trailing struct padding garbage (272)
	ev, err := Decode(h.bytes(old))
	if err != nil {
		t.Fatal(err)
	}
	k := trusted(ev)
	if k.AuditSessionObserved {
		t.Fatalf("audit fields invented from padding: %+v", k)
	}
	if _, _, ok := k.AuditSession(); ok {
		t.Fatal("old record reported an audit session")
	}
}

func TestDecodeForkCarriesChildAuditSession(t *testing.T) {
	h := v3Hdr{kind: KindProcFork, pid: 100, ppid: 1, cgroup: 42, start: 1_000, event: 9_000, parentStart: 10, pidns: 5, parentPidns: 5, comm: "sh"}
	ev, err := Decode(h.bytes(forkPayloadAudit(1001, 77)))
	if err != nil {
		t.Fatal(err)
	}
	l, s, ok := trusted(ev).AuditSession()
	if !ok || l != 1001 || s != 77 || ev.PID != 101 {
		t.Fatalf("fork audit: ok=%v %d/%d pid=%d", ok, l, s, ev.PID)
	}
	// 40-byte (pre-P2b-D) fork payload: no audit fields
	ev, err = Decode(h.bytes(forkPayloadAudit(1001, 77)[:40]))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := trusted(ev).AuditSession(); ok {
		t.Fatal("old fork record reported an audit session")
	}
}

// Unset values never become a session: loginuid -1 (no pam_loginuid login),
// sessionid -1 / 0, or an untrusted (non-backend) record.
func TestAuditSessionUnsetAndUntrusted(t *testing.T) {
	h := v3Hdr{kind: KindProcSpawn, pid: 200, ppid: 100, cgroup: 7, start: 5_000, event: 9_000, parentStart: 1_000, pidns: 4, parentPidns: 4, comm: "x"}
	for name, c := range map[string][2]uint32{
		"loginuid-unset":  {model.AuditUnset, 5},
		"sessionid-unset": {1001, model.AuditUnset},
		"sessionid-zero":  {1001, 0},
	} {
		ev, err := Decode(h.bytes(spawnPayloadAudit("/bin/x", c[0], c[1])))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, ok := trusted(ev).AuditSession(); ok {
			t.Fatalf("%s accepted as a session", name)
		}
	}
	ev, _ := Decode(h.bytes(spawnPayloadAudit("/bin/x", 1001, 9)))
	if _, _, ok := ev.KernelIdentity.AuditSession(); ok { // Observed unset: decoder output alone is not trusted
		t.Fatal("audit session trusted without the sensor boundary")
	}
}
