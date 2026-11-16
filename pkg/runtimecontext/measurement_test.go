package runtimecontext

import (
	"errors"
	"testing"
)

type brokenResult struct{ panicOnRead bool }

func (b brokenResult) LastInsertId() (int64, error) { return 0, errors.New("unavailable") }
func (b brokenResult) RowsAffected() (int64, error) {
	if b.panicOnRead {
		panic("optional metadata method failed")
	}
	return -1, nil
}
func TestUnavailableAffectedRowsDoNotBecomeKnownZeroOrCrashApplication(t *testing.T) {
	for _, r := range []brokenResult{{false}, {true}} {
		if rows, known := measuredAffectedRows(r); rows != 0 || known {
			t.Fatal("failed metadata became known rows", rows, known)
		}
	}
	if rows, known := measuredAffectedRows(nil); rows != 0 || known {
		t.Fatal(rows, known)
	}
}
func TestDatabaseMeasurementSchemaSeparatesMissingUnknownAndKnownZero(t *testing.T) {
	base := Database{System: "postgres", Database: "app", Principal: "reader", Object: "orders", Verb: "SELECT"}
	for _, mode := range []string{"unknown", "known-zero", "hidden-rows", "hidden-bytes", "rows-without-kind", "invalid-state", "attempt-result"} {
		t.Run(mode, func(t *testing.T) {
			d := base
			outcome := "success"
			switch mode {
			case "known-zero":
				d.RowsKnown = true
				d.RowsKind = "consumed"
				d.ResultState = "complete"
			case "hidden-rows":
				d.Rows = 1
			case "hidden-bytes":
				d.Bytes = 1
			case "rows-without-kind":
				d.RowsKnown = true
			case "invalid-state":
				d.ResultState = "fully-secure"
			case "attempt-result":
				outcome = "attempt"
				d.RowsKnown = true
				d.RowsKind = "affected"
			}
			err := (Operation{Kind: "database", Outcome: outcome, Database: &d}).validate()
			wantValid := mode == "unknown" || mode == "known-zero"
			if (err == nil) != wantValid {
				t.Fatal("invalid measurement acceptance", mode, err)
			}
		})
	}
}
