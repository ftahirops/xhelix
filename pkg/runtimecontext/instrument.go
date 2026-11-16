package runtimecontext

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/http"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/dbsemantic"
)

// keepContextAlive is owned and joined by the instrumented invocation. It
// preserves an explicit async context, never a mutable per-PID "current request".
func (r *Reporter) keepContextAlive(ctx context.Context) func() {
	done := make(chan struct{})
	joined := make(chan struct{})
	go func() {
		defer close(joined)
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				r.KeepAlive(ctx)
			}
		}
	}()
	return func() { close(done); <-joined }
}

// HTTP attaches a fresh execution to each request. Workflow/module are explicit
// route registration values; client-supplied trace headers and URLs are ignored.
func (r *Reporter) HTTP(workflow, module string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		ctx, err := r.Begin(req.Context(), "request", workflow, module)
		if err != nil {
			next.ServeHTTP(w, req)
			return
		}

		observed, response := newHTTPObservation(w, req.Method == http.MethodHead)
		stop := r.keepContextAlive(ctx)
		completed := false
		defer func() { stop(); r.EndHTTP(ctx, response.finish(completed, ctx.Err() != nil)) }()
		next.ServeHTTP(observed, req.WithContext(ctx))
		completed = true
	})
}
func (r *Reporter) RunJob(ctx context.Context, workflow, module string, run func(context.Context) error) error {
	execution, err := r.Begin(ctx, "job", workflow, module)
	if err != nil {
		return run(ctx)
	}
	stop := r.keepContextAlive(execution)
	completed := false
	outcome := "error"
	defer func() {
		stop()
		if !completed {
			outcome = "error"
		}
		if execution.Err() != nil {
			outcome = "canceled"
		}
		r.EndWithOutcome(execution, outcome)
	}()
	runErr := run(execution)
	completed = true
	if runErr == nil {
		outcome = "success"
	}
	return runErr
}

// ObserveSecret reports only the logical identity/purpose/provider and outcome.
// Actual secret release remains the responsibility of the configured provider.
func (r *Reporter) ObserveSecret(ctx context.Context, secret Secret, fetch func(context.Context) ([]byte, error)) ([]byte, error) {
	id := operationID()
	r.Operation(ctx, Operation{ID: id, Kind: "secret", Outcome: "attempt", Secret: &secret})
	value, err := fetch(ctx)
	outcome := "success"
	if err != nil {
		outcome = "error"
	}
	r.Operation(ctx, Operation{ID: id, Kind: "secret", Outcome: outcome, Secret: &secret})
	return value, err
}

type Queryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}
type Execer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

// Query uses explicit connection/object metadata. SQL and parameters stay local.
// Rows counts rows actually advanced by the application, not a native audit of
// all server-side work. Principal/object correctness is adapter asserted.
func (r *Reporter) Query(ctx context.Context, db Queryer, metadata Database, query string, args ...any) (*Rows, error) {
	metadata = databaseStatement(databaseAttempt(metadata, "consumed"), query)
	id := operationID()
	r.Operation(ctx, Operation{ID: id, Kind: "database", Outcome: "attempt", Database: &metadata})
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		r.Operation(ctx, Operation{ID: id, Kind: "database", Outcome: "error", Database: &metadata})
		return nil, err
	}
	return &Rows{rows: rows, reporter: r, ctx: ctx, metadata: metadata, operationID: id}, nil
}
func (r *Reporter) Exec(ctx context.Context, db Execer, metadata Database, query string, args ...any) (sql.Result, error) {
	metadata = databaseStatement(databaseAttempt(metadata, "affected"), query)
	id := operationID()
	r.Operation(ctx, Operation{ID: id, Kind: "database", Outcome: "attempt", Database: &metadata})
	result, err := db.ExecContext(ctx, query, args...)
	r.reportExec(ctx, id, metadata, result, err)
	return result, err
}
func databaseAttempt(d Database, kind string) Database {
	d.Rows = 0
	d.Bytes = 0
	d.RowsKnown = false
	d.BytesKnown = false
	d.ResultState = ""
	d.RowsKind = kind
	return d
}

func databaseStatement(d Database, query string) Database {
	d.StatementShape = dbsemantic.StatementShape(query)
	return d
}
func (r *Reporter) reportExec(ctx context.Context, id string, d Database, result sql.Result, err error) {
	outcome := "success"
	d.ResultState = "complete"
	if err != nil {
		outcome = "error"
		d.ResultState = "unknown"
	} else {
		d.Rows, d.RowsKnown = measuredAffectedRows(result)
	}
	r.Operation(ctx, Operation{ID: id, Kind: "database", Outcome: outcome, Database: &d})
}

// Measurement failures must not change the wrapped application's Exec result.
// A broken driver can panic in optional metadata methods; preserve unknown.
func measuredAffectedRows(result sql.Result) (rows uint64, known bool) {
	defer func() {
		if recover() != nil {
			rows = 0
			known = false
		}
	}()
	if result == nil {
		return 0, false
	}
	n, err := result.RowsAffected()
	if err != nil || n < 0 {
		return 0, false
	}
	return uint64(n), true
}

// Rows preserves explicit result-set iteration. Call Close even after Next
// returns false. Use NextResultSet until false to prove all sets completed.
// Close does not advance result sets; early/unverified close is partial evidence.
type Rows struct {
	rows        *sql.Rows
	reporter    *Reporter
	ctx         context.Context
	metadata    Database
	operationID string
	iterMu      sync.Mutex // serializes iteration; Close can interrupt a blocked Next
	mu          sync.Mutex // measurement state; never held across native calls/telemetry
	partial     bool
	setEnded    bool
	done        bool
	scanErr     error
}

func (r *Rows) Next() bool {
	r.iterMu.Lock()
	defer r.iterMu.Unlock()
	ok := r.rows.Next()
	err := r.rows.Err()
	r.mu.Lock()
	if !r.done {
		if ok {
			r.metadata.Rows++
		} else {
			r.setEnded = true
		}
	}
	r.mu.Unlock()
	if !ok && err != nil {
		r.finish(err, false, true)
	}
	return ok
}
func (r *Rows) NextResultSet() bool {
	r.iterMu.Lock()
	defer r.iterMu.Unlock()
	r.mu.Lock()
	if !r.setEnded && !r.done {
		r.partial = true
	}
	r.mu.Unlock()
	ok := r.rows.NextResultSet()
	r.mu.Lock()
	r.setEnded = false
	r.mu.Unlock()
	if !ok {
		r.finish(r.rows.Err(), true, true)
	}
	return ok
}
func (r *Rows) Scan(dest ...any) error {
	r.iterMu.Lock()
	defer r.iterMu.Unlock()
	err := r.rows.Scan(dest...)
	if err != nil {
		r.mu.Lock()
		r.scanErr = err
		r.mu.Unlock()
	}
	return err
}
func (r *Rows) Err() error                 { return r.rows.Err() }
func (r *Rows) Columns() ([]string, error) { return r.rows.Columns() }
func (r *Rows) Close() error {
	// A concurrent Close must still interrupt native iteration. In that case
	// it cannot establish a complete, final row count for the in-flight call.
	exclusive := r.iterMu.TryLock()
	if exclusive {
		defer r.iterMu.Unlock()
	}
	err := r.rows.Close()
	reportErr := err
	if reportErr == nil {
		reportErr = r.rows.Err()
	}
	r.finish(reportErr, false, exclusive)
	return err
}
func (r *Rows) finish(err error, complete, known bool) {
	r.mu.Lock()
	if r.done {
		r.mu.Unlock()
		return
	}
	r.done = true
	if err == nil {
		err = r.scanErr
	}
	metadata := r.metadata
	metadata.RowsKnown = known
	if !known {
		metadata.Rows = 0
	}
	metadata.ResultState = "partial"
	if complete && err == nil && !r.partial {
		metadata.ResultState = "complete"
	}
	r.mu.Unlock()
	outcome := "success"
	if err != nil {
		outcome = "error"
	}
	r.reporter.Operation(r.ctx, Operation{ID: r.operationID, Kind: "database", Outcome: outcome, Database: &metadata})
}

// Prepared carries no request identity. Every execution receives the current
// caller context, so reuse in a pool cannot borrow a previous request's context.
type Prepared struct {
	stmt     *sql.Stmt
	reporter *Reporter
	metadata Database
}

func (r *Reporter) Prepare(ctx context.Context, db *sql.DB, metadata Database, query string) (*Prepared, error) {
	metadata = databaseStatement(metadata, query)
	stmt, err := db.PrepareContext(ctx, query)
	if err != nil {
		return nil, err
	}
	return &Prepared{stmt: stmt, reporter: r, metadata: metadata}, nil
}
func (p *Prepared) Query(ctx context.Context, args ...any) (*Rows, error) {
	metadata := databaseAttempt(p.metadata, "consumed")
	id := operationID()
	p.reporter.Operation(ctx, Operation{ID: id, Kind: "database", Outcome: "attempt", Database: &metadata})
	rows, err := p.stmt.QueryContext(ctx, args...)
	if err != nil {
		p.reporter.Operation(ctx, Operation{ID: id, Kind: "database", Outcome: "error", Database: &metadata})
		return nil, err
	}
	return &Rows{rows: rows, reporter: p.reporter, ctx: ctx, metadata: metadata, operationID: id}, nil
}
func (p *Prepared) Exec(ctx context.Context, args ...any) (sql.Result, error) {
	metadata := databaseAttempt(p.metadata, "affected")
	id := operationID()
	p.reporter.Operation(ctx, Operation{ID: id, Kind: "database", Outcome: "attempt", Database: &metadata})
	result, err := p.stmt.ExecContext(ctx, args...)
	p.reporter.reportExec(ctx, id, metadata, result, err)
	return result, err
}
func (p *Prepared) Close() error { return p.stmt.Close() }

func operationID() string {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(id[:])
}
