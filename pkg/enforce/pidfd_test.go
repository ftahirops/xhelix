package enforce

import (
	"errors"
	"os"
	"testing"
)

type fakeProcessHandle struct {
	signals   []os.Signal
	closed    int
	signalErr error
}

func (h *fakeProcessHandle) Signal(sig os.Signal) error {
	h.signals = append(h.signals, sig)
	return h.signalErr
}
func (h *fakeProcessHandle) Close() error { h.closed++; return nil }

func TestSystemQuarantineRefusesUnknownAndRecycledIdentity(t *testing.T) {
	for _, tc := range []struct {
		name  string
		known bool
		live  uint64
		want  error
	}{
		{"unknown", false, 10, errIdentityUnknown},
		{"recycled", true, 11, errPIDRecycled},
	} {
		for _, action := range []string{"resume", "kill"} {
			t.Run(tc.name+"/"+action, func(t *testing.T) {
				h := &fakeProcessHandle{}
				q := NewSystemQuarantine()
				q.openProcess = func(uint32) (processHandle, uint64, error) { return h, tc.live, nil }
				q.records[42] = &QuarantineRecord{PID: 42, StartTicks: 10, StartTicksOK: tc.known, State: "stopped"}
				var err error
				if action == "resume" {
					err = q.Resume(42)
				} else {
					err = q.Kill(42)
				}
				if !errors.Is(err, tc.want) {
					t.Fatalf("got %v, want %v", err, tc.want)
				}
				if len(h.signals) != 0 || q.records[42].State != "stopped" {
					t.Fatalf("unsafe action executed: handle=%+v record=%+v", h, q.records[42])
				}
				if tc.known && h.closed != 1 {
					t.Fatal("rejected handle leaked")
				}
			})
		}
	}
}

func TestSystemQuarantineClosesHandleOnSignalFailure(t *testing.T) {
	fail := errors.New("process exited")
	h := &fakeProcessHandle{signalErr: fail}
	q := NewSystemQuarantine()
	q.openProcess = func(uint32) (processHandle, uint64, error) { return h, 10, nil }
	q.records[42] = &QuarantineRecord{PID: 42, StartTicks: 10, StartTicksOK: true, State: "stopped"}
	if err := q.Kill(42); !errors.Is(err, fail) {
		t.Fatalf("signal error lost: %v", err)
	}
	if h.closed != 1 || q.records[42].State != "stopped" {
		t.Fatalf("failed signal cleanup: handle=%+v record=%+v", h, q.records[42])
	}
}

func TestSystemQuarantineNeverFallsBackToNumericPID(t *testing.T) {
	fail := errors.New("pidfds blocked")
	q := NewSystemQuarantine()
	q.openProcess = func(uint32) (processHandle, uint64, error) { return nil, 0, fail }
	q.send = func(int, os.Signal) error { t.Fatal("numeric PID fallback used"); return nil }
	q.records[42] = &QuarantineRecord{PID: 42, StartTicks: 10, StartTicksOK: true, State: "stopped"}
	if err := q.Kill(42); !errors.Is(err, fail) {
		t.Fatalf("open error lost: %v", err)
	}
}
