//go:build xhelix_vm

package main

import (
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/shadowgate"
)

// TEST-ONLY (build tag xhelix_vm, never built by `make build`/`make deb`):
// an accelerated clock for disposable-VM proof of the REAL chain
// learn -> review -> 168-window shadow soak -> signed activation -> arm.
// The real 7+7 day clock cannot be waited for in a test; the code that runs
// is the production code, only its notion of "now" is injected.
//
//   - XHELIX_VM_CLOCK_SCALE=N (default 1): virtual time runs N times faster.
//   - the file <state>/vm-clock.freeze stops virtual time (needed around
//     prepare/sign/commit: the 15 minute signature window is virtual time).
//   - the virtual clock is persisted (<state>/vm-clock.json) so a daemon
//     restart continues from where it stopped (downtime is not accelerated).
const vclockMarker = "xhelix-vm-injected-clock"

const vclockEnabled = true

const vclockMinInterval = 250 * time.Millisecond

type vclockT struct {
	mu       sync.Mutex
	scale    float64
	rLast    time.Time
	vLast    time.Time
	vStart   time.Time
	frozen   bool
	chkAt    time.Time
	saveAt   time.Time
	freezeFn func() bool
	saveFn   func(time.Time)
}

var (
	vclockOnce sync.Once
	vclockInst *vclockT
)

func vclockStatePath(name string) string { return filepath.Join(daemonStateDir, name) }

func vclockGet() *vclockT {
	vclockOnce.Do(func() {
		scale := 1.0
		if s, err := strconv.ParseFloat(os.Getenv("XHELIX_VM_CLOCK_SCALE"), 64); err == nil && s > 0 {
			scale = s
		}
		now := time.Now()
		c := &vclockT{scale: scale, rLast: now, vLast: now.UTC(), chkAt: now}
		if raw, err := os.ReadFile(vclockStatePath("vm-clock.json")); err == nil {
			var st struct {
				V time.Time `json:"v"`
			}
			if json.Unmarshal(raw, &st) == nil && !st.V.IsZero() {
				c.vLast = st.V.UTC()
			}
		}
		c.vStart = c.vLast
		c.freezeFn = func() bool { _, err := os.Stat(vclockStatePath("vm-clock.freeze")); return err == nil }
		c.saveFn = func(v time.Time) {
			raw, _ := json.Marshal(map[string]time.Time{"v": v})
			tmp := vclockStatePath("vm-clock.json.tmp")
			if os.WriteFile(tmp, raw, 0o600) == nil {
				_ = os.Rename(tmp, vclockStatePath("vm-clock.json"))
			}
		}
		vclockInst = c
		slog.Warn(vclockMarker+": accelerated test clock ACTIVE (xhelix_vm build, never a release)", "scale", scale, "start", c.vLast)
	})
	return vclockInst
}

// advance moves virtual time by the real time elapsed at the previous rate.
// Caller holds mu.
func (c *vclockT) advance() (time.Time, float64) {
	r := time.Now()
	rate := c.scale
	if c.frozen {
		rate = 0
	}
	c.vLast = c.vLast.Add(time.Duration(float64(r.Sub(c.rLast)) * rate))
	c.rLast = r
	if r.Sub(c.chkAt) >= 100*time.Millisecond {
		c.frozen, c.chkAt = c.freezeFn(), r
	}
	if r.Sub(c.saveAt) >= 50*time.Millisecond {
		c.saveFn(c.vLast)
		c.saveAt = r
	}
	return r, rate
}

func vclockNow() time.Time {
	c := vclockGet()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.advance()
	return c.vLast
}

// vclockInterval shortens a chain ticker period by the scale.
func vclockInterval(d time.Duration) time.Duration {
	s := vclockGet().scale
	if s <= 1 {
		return d
	}
	// 250ms floor: faster loss sampling/flushing/ticking only burns CPU on a
	// small VM and the resulting loss would itself make windows incomplete.
	if n := time.Duration(float64(d) / s); n >= vclockMinInterval {
		return n
	}
	return vclockMinInterval
}

// vclockTickInterval is the shadow gate's tick. It must stay well below the
// gate's StartTolerance (90s of virtual time): a window that opens later than
// that after its hour boundary is incomplete, so at 400x a 250ms tick (100s
// virtual) would randomly invalidate windows. 1/3 of the tolerance, 20ms floor.
func vclockTickInterval(d time.Duration) time.Duration {
	s := vclockGet().scale
	if s <= 1 {
		return d
	}
	n := time.Duration(float64(30*time.Second) / s) // 30s virtual: a third of StartTolerance
	if n < 20*time.Millisecond {
		n = 20 * time.Millisecond
	}
	if n > d {
		n = d
	}
	return n
}

// vclockEventTime maps a real event timestamp to virtual time.
func vclockEventTime() func(time.Time) time.Time {
	c := vclockGet()
	return func(t time.Time) time.Time {
		c.mu.Lock()
		defer c.mu.Unlock()
		r, rate := c.advance()
		if t.IsZero() {
			return c.vLast
		}
		return c.vLast.Add(-time.Duration(float64(r.Sub(t)) * rate))
	}
}

// vclockShadow reports Mono as the virtual time of the most recent Wall()
// sample, so a tick that reads Wall then Mono sees them agree exactly: at a
// 360x scale a few ms of scheduling jitter between two separate reads would
// otherwise look like a >5s clock jump and falsely mark windows incomplete.
// (shadowgate always reads Wall first, then Mono, in the same tick.)
type vclockShadow struct {
	mu   sync.Mutex
	last time.Time
}

func (s *vclockShadow) Wall() time.Time {
	w := vclockNow()
	s.mu.Lock()
	s.last = w
	s.mu.Unlock()
	return w
}

func (s *vclockShadow) Mono() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last.Sub(vclockGet().vStart)
}

func vclockShadowClock() shadowgate.Clock { return &vclockShadow{} }
