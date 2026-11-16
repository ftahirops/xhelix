package runtimecontext

import (
	"errors"
	"strings"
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

func TestDatabaseStatementCaptureUsesOnlyRedactedShape(t *testing.T) {
	metadata := Database{System: "postgres", Database: "app", Principal: "reader", Object: "orders", Verb: "SELECT"}
	first := databaseStatement(databaseAttempt(metadata, "consumed"), "SELECT * FROM orders WHERE email='alice@example.test' AND id=$1")
	second := databaseStatement(databaseAttempt(metadata, "consumed"), "select  * from orders where email='bob@example.test' and id=$1")
	if len(first.StatementShape) != 64 || first.StatementShape != second.StatementShape {
		t.Fatalf("query wrappers did not capture equivalent redacted shape: %q != %q", first.StatementShape, second.StatementShape)
	}
	if strings.Contains(first.StatementShape, "alice") || strings.Contains(first.StatementShape, "example") {
		t.Fatalf("literal entered statement shape: %q", first.StatementShape)
	}
	oversized := databaseStatement(metadata, strings.Repeat("x", 16<<10+1))
	if oversized.StatementShape != "" {
		t.Fatalf("oversized query was fingerprinted: %q", oversized.StatementShape)
	}
}
