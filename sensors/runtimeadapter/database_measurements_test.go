//go:build linux

package runtimeadapter

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/runtimecontext"
)

// This driver makes extra result-set advancement observable independently of
// telemetry, so completeness tests also detect instrumentation side effects.
type resultFixture struct {
	sets       [][]driver.Value
	nextSets   atomic.Int64
	closed     atomic.Int64
	execResult driver.Result
	execErr    error
}
type resultConnector struct{ f *resultFixture }

func (c resultConnector) Connect(context.Context) (driver.Conn, error) { return resultConn{c.f}, nil }
func (c resultConnector) Driver() driver.Driver                        { return resultDriver{} }

type resultDriver struct{}

func (resultDriver) Open(string) (driver.Conn, error) { return nil, errors.New("use connector") }

type resultConn struct{ f *resultFixture }

func (c resultConn) Close() error                        { return nil }
func (c resultConn) Begin() (driver.Tx, error)           { return nil, errors.New("not supported") }
func (c resultConn) Prepare(string) (driver.Stmt, error) { return resultStmt{c.f}, nil }
func (c resultConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	return &resultRows{f: c.f}, nil
}
func (c resultConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	return c.f.execResult, c.f.execErr
}

type resultStmt struct{ f *resultFixture }

func (s resultStmt) Close() error                               { return nil }
func (s resultStmt) NumInput() int                              { return -1 }
func (s resultStmt) Exec([]driver.Value) (driver.Result, error) { return s.f.execResult, s.f.execErr }
func (s resultStmt) Query([]driver.Value) (driver.Rows, error)  { return &resultRows{f: s.f}, nil }

type resultRows struct {
	f        *resultFixture
	set, pos int
}

func (r *resultRows) Columns() []string { return []string{"value"} }
func (r *resultRows) Close() error      { r.f.closed.Add(1); return nil }
func (r *resultRows) Next(dest []driver.Value) error {
	if r.set >= len(r.f.sets) || r.pos >= len(r.f.sets[r.set]) {
		return io.EOF
	}
	dest[0] = r.f.sets[r.set][r.pos]
	r.pos++
	return nil
}
func (r *resultRows) HasNextResultSet() bool { return r.set+1 < len(r.f.sets) }
func (r *resultRows) NextResultSet() error {
	r.f.nextSets.Add(1)
	if !r.HasNextResultSet() {
		return io.EOF
	}
	r.set++
	r.pos = 0
	return nil
}
func databaseMetadata() runtimecontext.Database {
	// Deliberately stale measurements must be reset by each execution wrapper.
	return runtimecontext.Database{System: "sqlite", Database: "app", Principal: "reader", Object: "items", Verb: "SELECT", Rows: 999, RowsKnown: true, Bytes: 888, BytesKnown: true, RowsKind: "affected", ResultState: "complete"}
}
func receiveOperationResult(t *testing.T, out <-chan model.Event) (model.Event, model.Event) {
	t.Helper()
	var result, end model.Event
	for i := 0; i < 4; i++ {
		select {
		case e := <-out:
			if e.Tags["runtime_outcome"] == "success" || e.Tags["runtime_outcome"] == "error" {
				result = e
			}
			if e.Tags["kind"] == "runtime_end" {
				end = e
			}
			if e.Tags["runtime_outcome"] == "attempt" && (e.Tags["db_rows_known"] != "false" || e.Tags["db_bytes_known"] != "false" || e.Tags["db_rows"] != "" || e.Tags["db_bytes"] != "") {
				t.Fatal("stale result measurements leaked into attempt", e.Tags)
			}
		case <-time.After(time.Second):
			t.Fatal("missing runtime operation report")
		}
	}
	if result.Execution == nil || end.Execution == nil {
		t.Fatal("missing result/end")
	}
	return result, end
}

func TestQueryMeasurementsPreservePartialUnknownAndMultipleResultSets(t *testing.T) {
	for _, mode := range []string{"complete", "empty", "early-close", "unverified-end", "skip-set", "scan-error"} {
		t.Run(mode, func(t *testing.T) {
			_, reporter, out, _ := transportFixture(t)
			f := &resultFixture{sets: [][]driver.Value{{int64(1), int64(2)}, {int64(3)}}}
			if mode == "empty" {
				f.sets = [][]driver.Value{{}}
			}
			if mode == "scan-error" {
				f.sets = [][]driver.Value{{"not-an-integer"}}
			}
			db := sql.OpenDB(resultConnector{f})
			defer db.Close()
			ctx, err := reporter.Begin(context.Background(), "request", "GET /orders", "orders")
			if err != nil {
				t.Fatal(err)
			}
			rows, err := reporter.Query(ctx, db, databaseMetadata(), "private SQL stays local")
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "early-close":
				if !rows.Next() {
					t.Fatal("expected row")
				}
			case "unverified-end":
				for rows.Next() {
				}
			case "skip-set":
				if !rows.NextResultSet() {
					t.Fatal("expected second set")
				}
				for rows.Next() {
				}
				if rows.NextResultSet() {
					t.Fatal("unexpected set")
				}
			default:
				for {
					for rows.Next() {
						if mode == "scan-error" {
							var n int
							if rows.Scan(&n) == nil {
								t.Fatal("expected scan error")
							}
						}
					}
					if !rows.NextResultSet() {
						break
					}
				}
			}
			if err := rows.Close(); err != nil {
				t.Fatal(err)
			}
			if err := rows.Close(); err != nil {
				t.Fatal(err)
			} // exactly one terminal report
			if err := reporter.End(ctx); err != nil {
				t.Fatal(err)
			}
			result, end := receiveOperationResult(t, out)
			wantRows, wantState, wantOutcome, wantSets := "3", "complete", "success", int64(1)
			switch mode {
			case "empty":
				wantRows, wantSets = "0", 0
			case "early-close":
				wantRows, wantState, wantSets = "1", "partial", 0
			case "unverified-end":
				wantRows, wantState, wantSets = "2", "partial", 0
			case "skip-set":
				wantRows, wantState = "1", "partial"
			case "scan-error":
				wantRows, wantState, wantOutcome, wantSets = "1", "partial", "error", 0
			}
			tags := result.Tags
			if tags["db_rows"] != wantRows || tags["db_rows_known"] != "true" || tags["db_rows_kind"] != "consumed" || tags["db_result_state"] != wantState || tags["runtime_outcome"] != wantOutcome || tags["db_bytes_known"] != "false" || tags["db_bytes"] != "" {
				t.Fatal("incorrect result measurement", tags)
			}
			clean := mode == "complete" || mode == "empty"
			if (end.Tags["learning_exclusion"] == "") != clean {
				t.Fatal("partial/failed result admitted or clean result excluded", end.Tags)
			}
			if f.nextSets.Load() != wantSets {
				t.Fatalf("instrumentation changed result-set advancement: got %d want %d", f.nextSets.Load(), wantSets)
			}
			if f.closed.Load() != 1 {
				t.Fatal("native rows not closed exactly once", f.closed.Load())
			}
		})
	}
}

func TestExecAffectedRowsDistinguishKnownZeroAndUnsupportedCounts(t *testing.T) {
	for _, prepared := range []bool{false, true} {
		for _, mode := range []string{"zero", "unknown", "error"} {
			t.Run(fmt.Sprintf("prepared=%t/%s", prepared, mode), func(t *testing.T) {
				_, reporter, out, _ := transportFixture(t)
				f := &resultFixture{execResult: driver.RowsAffected(0)}
				if mode == "unknown" {
					f.execResult = driver.ResultNoRows
				}
				if mode == "error" {
					f.execResult = nil
					f.execErr = errors.New("driver failed")
				}
				db := sql.OpenDB(resultConnector{f})
				defer db.Close()
				ctx, err := reporter.Begin(context.Background(), "request", "GET /orders", "orders")
				if err != nil {
					t.Fatal(err)
				}
				var result sql.Result
				if prepared {
					stmt, e := reporter.Prepare(ctx, db, databaseMetadata(), "private prepared SQL")
					if e != nil {
						t.Fatal(e)
					}
					defer stmt.Close()
					result, err = stmt.Exec(ctx)
				} else {
					result, err = reporter.Exec(ctx, db, databaseMetadata(), "private SQL")
				}
				if err != f.execErr {
					t.Fatal("instrumentation changed application error", err)
				}
				if err == nil {
					gotN, gotErr := result.RowsAffected()
					wantN, wantErr := f.execResult.RowsAffected()
					if gotN != wantN || (gotErr == nil) != (wantErr == nil) {
						t.Fatal("instrumentation changed affected-row result", gotN, gotErr)
					}
				} else if result != nil {
					t.Fatal("instrumentation added a result on error")
				}
				if err := reporter.End(ctx); err != nil {
					t.Fatal(err)
				}
				e, end := receiveOperationResult(t, out)
				if e.Tags["db_rows_kind"] != "affected" || e.Tags["db_bytes_known"] != "false" {
					t.Fatal(e.Tags)
				}
				if mode == "zero" {
					if e.Tags["db_rows_known"] != "true" || e.Tags["db_rows"] != "0" || end.Tags["learning_exclusion"] != "" {
						t.Fatal("known zero confused with unknown", e.Tags, end.Tags)
					}
				} else if e.Tags["db_rows_known"] != "false" || e.Tags["db_rows"] != "" || end.Tags["learning_exclusion"] == "" {
					t.Fatal("unsupported result count became known zero or trained", e.Tags, end.Tags)
				}
			})
		}
	}
}
