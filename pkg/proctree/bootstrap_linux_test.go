//go:build linux

package proctree

import (
	"os"
	"strconv"
	"testing"
)

func TestParseProcStatStart(t *testing.T) {
	// comm with spaces and parentheses; starttime (field 22) = 4321 ticks.
	stat := "1234 (we ird) (comm)) S 1 1234 1234 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 4321 1000000 100 18446744073709551615"
	start, tk := parseProcStatStart(stat, 100)
	if start != 4321*tick || tk != tick {
		t.Fatalf("start=%d tick=%d", start, tk)
	}
	for _, bad := range []string{"", "1234 (x) S 1", "1234 x S"} {
		if s, _ := parseProcStatStart(bad, 100); s != 0 {
			t.Errorf("%q parsed to %d", bad, s)
		}
	}
	if s, _ := parseProcStatStart(stat, 0); s != 0 {
		t.Error("zero tick rate accepted")
	}
}

// Smoke test against the live /proc: this test process has a start time,
// and the clock tick rate is read from the auxiliary vector.
func TestProcStartBootNSSelf(t *testing.T) {
	start, tk := procStartBootNS(strconv.Itoa(os.Getpid()))
	if start == 0 || tk == 0 || tk != uint64(1_000_000_000)/clockTicksPerSecond() {
		t.Fatalf("start=%d tick=%d clk_tck=%d", start, tk, clockTicksPerSecond())
	}
}
