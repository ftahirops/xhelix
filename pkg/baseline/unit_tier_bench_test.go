package baseline

import (
	"fmt"
	"testing"
	"time"
)

// BenchmarkTierUnits measures one periodic tier pass over a synthetic
// 14-day history: 20 units x 1 profile x 24 windows/day, 40 destinations,
// 10 execs and 20 file classes per window.
func BenchmarkTierUnits(b *testing.B) {
	dir := b.TempDir()
	st, err := NewStore(dir, nil)
	if err != nil {
		b.Fatal(err)
	}
	start := time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC)
	for d := 0; d < 14; d++ {
		var ws []*Window
		for u := 0; u < 20; u++ {
			for h := 0; h < 24; h++ {
				at := start.AddDate(0, 0, d).Add(time.Duration(h) * time.Hour)
				w := unitWindow(fmt.Sprintf("svc%02d.service", u), testSHA, at, fullSources)
				for i := 0; i < 40; i++ {
					ip := fmt.Sprintf("198.51.%d.%d", u, i)
					w.NetOut[ip+"|443"] = dest(ip, 443, at, nil)
				}
				w.Execs = map[string]*ExecStat{}
				for i := 0; i < 10; i++ {
					p := fmt.Sprintf("/usr/bin/tool%d", i)
					w.Execs[testSHA2+"|"+p] = &ExecStat{SHA256: testSHA2, Path: p, Count: 1}
				}
				w.FileAccess = map[string]uint64{}
				for i := 0; i < 20; i++ {
					w.FileAccess[fmt.Sprintf("read:class%d", i)] = 1
				}
				ws = append(ws, w)
			}
		}
		st.WriteSync(ws)
	}
	st.Stop()
	f := &tierFixture{bad: map[string]bool{}}
	env := newTierFixtureEnv(f)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		n := 0
		if _, _, err := TierUnits(TierUnitsOptions{Dir: dir, Now: start.AddDate(0, 0, 14), Env: env}, func(_ string, ps []*ProfileDossier) {
			for _, p := range ps {
				n += len(p.Items)
			}
		}); err != nil || n == 0 {
			b.Fatalf("%v %d", err, n)
		}
	}
}
