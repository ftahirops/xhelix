package autobaseline

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestObservationBudgetsRemainBoundedAndBlockPromotion(t *testing.T) {
	for _, dimension := range []string{"images", "per-image", "total", "bytes", "hash-history", "key-size"} {
		t.Run(dimension, func(t *testing.T) {
			limits := Limits{MaxImages: 3, MaxBehaviorsPerImage: 3, MaxBehaviors: 5, MaxSHAsPerImage: 2, MaxBytes: 8192, MaxImageBytes: 128, MaxActionBytes: 32, MaxDetailBytes: 128}
			if dimension == "bytes" {
				limits.MaxBytes = 512
			}
			m, err := New(Options{Limits: limits, Observation: time.Nanosecond})
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 200; i++ {
				image := "app"
				b := Behavior{Action: "spawn", Detail: "worker"}
				switch dimension {
				case "images":
					image = fmt.Sprintf("app-%d", i)
				case "per-image":
					b.Detail = fmt.Sprintf("worker-%d", i)
				case "total":
					image = fmt.Sprintf("app-%d", i%3)
					b.Detail = fmt.Sprintf("worker-%d", i/3)
				case "bytes":
					image = fmt.Sprintf("app-%d", i)
				case "hash-history":
					image = fmt.Sprintf("app|sha:%064x", i)
				case "key-size":
					image = strings.Repeat("x", 129)
				}
				m.Observe(image, b)
			}
			st := m.Status()
			if st.BinariesObserved > limits.MaxImages || st.BehaviorsTotal > limits.MaxBehaviors || st.MemoryBytes > limits.MaxBytes || !st.Incomplete || st.DroppedObservations == 0 {
				t.Fatalf("unbounded or silent %s loss: %+v", dimension, st)
			}
			for _, bs := range m.memCache {
				if len(bs) > limits.MaxBehaviorsPerImage {
					t.Fatal("per-image key cap bypassed")
				}
			}
			for _, hs := range m.shaHistory {
				if len(hs) > limits.MaxSHAsPerImage {
					t.Fatal("SHA history cap bypassed")
				}
			}
			if err := m.Tick(context.Background()); err == nil {
				t.Fatal("automatic seal ignored observed loss")
			}
			if err := m.ForceSeal(context.Background()); err == nil {
				t.Fatal("forced seal ignored observed loss")
			}
			if m.Mode() != ModeObserve || m.IsKnown("app", Behavior{Action: "spawn", Detail: "worker"}) {
				t.Fatal("partial cache became authority")
			}
		})
	}
}

func TestSmallRepeatedObservationsDoNotConsumeMoreKeyBudget(t *testing.T) {
	m, err := New(Options{Limits: Limits{MaxImages: 1, MaxBehaviorsPerImage: 1, MaxBehaviors: 1, MaxBytes: 2048}})
	if err != nil {
		t.Fatal(err)
	}
	b := Behavior{Action: "spawn", Detail: "worker"}
	m.Observe("app|sha:first", b)
	before := m.Status()
	for i := 0; i < 10000; i++ {
		m.Observe("app|sha:first", b)
	}
	after := m.Status()
	if before.MemoryBytes != after.MemoryBytes || after.Incomplete || after.BehaviorsTotal != 1 {
		t.Fatal("existing counter grew key retention", before, after)
	}
	if err := m.ForceSeal(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !m.IsKnown("app|sha:first", b) {
		t.Fatal("small normal fixture lost compatibility")
	}
}

func TestLossMetadataSurvivesCleanRestartAndCannotBeResetByLargerLimits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ab.db")
	m, err := New(Options{DBPath: path, Limits: Limits{MaxImages: 1}})
	if err != nil {
		t.Fatal(err)
	}
	m.Observe("one", Behavior{Action: "spawn", Detail: "worker"})
	m.Observe("two", Behavior{Action: "spawn", Detail: "worker"})
	if !m.Status().LossPendingPersistence {
		t.Fatal("loss persistence uncertainty hidden")
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	restored, err := New(Options{DBPath: path, Limits: Limits{MaxImages: 10}})
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if !restored.Status().Incomplete || restored.Status().DroppedObservations != 0 {
		t.Fatal("restart invented complete history or lifetime count", restored.Status())
	}
	if err := restored.ForceSeal(context.Background()); err == nil {
		t.Fatal("larger budget silently repaired lost evidence")
	}
}

func TestBoundedLoadDoesNotDeleteRowsOrExposePartialFamiliarity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ab.db")
	original, err := New(Options{DBPath: path})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		original.Observe(fmt.Sprintf("image-%d", i), Behavior{Action: "spawn", Detail: "worker"})
	}
	if err := original.ForceSeal(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := original.Close(); err != nil {
		t.Fatal(err)
	}
	m, err := New(Options{DBPath: path, Limits: Limits{MaxImages: 2}})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	st := m.Status()
	if !st.Incomplete || !st.LoadTruncated || st.BinariesObserved != 2 || st.BehaviorsTotal != 2 {
		t.Fatal("load silently accepted oversized profile", st)
	}
	if m.IsKnown("image-0", Behavior{Action: "spawn", Detail: "worker"}) {
		t.Fatal("partial loaded profile supplied familiarity")
	}
	var rows int
	if err := m.db.QueryRow("SELECT count(*) FROM profile").Scan(&rows); err != nil || rows != 8 {
		t.Fatal("load budget deleted existing observations", rows, err)
	}
}

func TestLoadAndReviewBoundStringsAndTotalBytes(t *testing.T) {
	for _, mode := range []string{"string", "rows", "bytes"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "ab.db")
			seed, err := New(Options{DBPath: path})
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 4; i++ {
				if _, err := seed.db.Exec("INSERT INTO profile(image,action,detail) VALUES(?,?,?)", fmt.Sprintf("image-%d", i), "spawn", strings.Repeat("x", 1024)); err != nil {
					t.Fatal(err)
				}
			}
			if err := seed.Close(); err != nil {
				t.Fatal(err)
			}
			l := Limits{}
			switch mode {
			case "string":
				l.MaxDetailBytes = 128
			case "rows":
				l.MaxBehaviors = 2
			case "bytes":
				l.MaxBytes = 2048
			}
			m, err := New(Options{DBPath: path, Limits: l, ObservationOnly: true})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			if !m.Status().Incomplete || !m.Status().LoadTruncated {
				t.Fatal("load did not expose bounded truncation", mode, m.Status())
			}
			entries, err := m.Review(context.Background())
			if err == nil || entries != nil {
				t.Fatal("review returned a prefix as complete or exceeded budget", mode, err)
			}
		})
	}
}

func TestLossMarkerCommitFailureRetainsPendingCountsAndLoss(t *testing.T) {
	m, err := New(Options{DBPath: filepath.Join(t.TempDir(), "ab.db"), ObservationOnly: true, Limits: Limits{MaxImages: 1}})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	m.Observe("one", Behavior{Action: "spawn"})
	m.Observe("two", Behavior{Action: "spawn"})
	if _, err := m.db.Exec("CREATE TRIGGER fail_loss BEFORE INSERT ON state WHEN NEW.key='observation_loss' BEGIN SELECT RAISE(ABORT,'loss persistence unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if err := m.Tick(context.Background()); err == nil {
		t.Fatal("failed loss persistence appeared successful")
	}
	if !m.Status().LossPendingPersistence || !m.Status().Incomplete {
		t.Fatal("failed write cleared loss state")
	}
	if _, err := m.db.Exec("DROP TRIGGER fail_loss"); err != nil {
		t.Fatal(err)
	}
	if err := m.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if m.Status().LossPendingPersistence {
		t.Fatal("successful flush did not persist loss")
	}
	rows, err := m.Review(context.Background())
	if err != nil || len(rows) != 1 || rows[0].Hits != 1 {
		t.Fatal("failed loss transaction dropped or duplicated pending counters", rows, err)
	}
	if err := m.ForceSeal(context.Background()); err == nil {
		t.Fatal("successful retry cleared sticky incompleteness")
	}
}

func TestInvalidRetentionLimitsDoNotCreateStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ab.db")
	for _, limits := range []Limits{{MaxImages: -1}, {MaxBehaviors: 1 << 21}, {MaxBytes: 257 << 20}, {MaxActionBytes: 1025}, {MaxImageBytes: 32769}} {
		if m, err := New(Options{DBPath: path, Limits: limits}); err == nil || m != nil {
			t.Fatal("invalid budget accepted")
		}
	}
}
