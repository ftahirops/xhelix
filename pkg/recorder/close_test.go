package recorder

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

func closeEvent(chain string, now time.Time) model.Event {
	return model.Event{Sensor: "ebpf.spawn", Comm: "curl", Image: "/usr/bin/curl", Time: now,
		Tags: map[string]string{"learnable": "true", "app_id": "shop", "chain_id": chain}}
}

func TestRecorderCloseFinalPersist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rec.db")
	st, err := NewStore(Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	acc := NewAccumulator(time.Hour)
	r := New(acc, st)
	defer r.Close()
	now := time.Now()
	r.Observe(closeEvent("active-1", now))
	r.Observe(closeEvent("active-2", now))
	if err := r.Tick(now); err != nil {
		t.Fatal(err)
	}
	if rows, err := st.AllShapes(); err != nil || len(rows) != 0 {
		t.Fatalf("active chains persisted early: rows=%v, err=%v", rows, err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r.Observe(closeEvent("late", now))
	if err := r.Tick(now.Add(2 * time.Hour)); !errors.Is(err, ErrClosed) {
		t.Fatalf("Tick after Close=%v", err)
	}
	if chains := acc.FlushAll(); len(chains) != 0 {
		t.Fatalf("late Observe accepted: %v", chains)
	}
	if err := st.db.Ping(); err == nil {
		t.Fatal("store is still open")
	}
	reopened, err := NewStore(Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	rows, err := reopened.Shapes("shop")
	if err != nil || len(rows) != 1 || rows[0].Count != 2 {
		t.Fatalf("final persisted shapes=%+v, err=%v", rows, err)
	}
	exemplars, err := reopened.Exemplars("shop", rows[0].ShapeHash)
	if err != nil || len(exemplars) == 0 {
		t.Fatalf("final exemplars=%v, err=%v", exemplars, err)
	}
}

func TestRecorderConcurrentTickObserveClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rec.db")
	st, err := NewStore(Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	acc := NewAccumulator(time.Second)
	r := New(acc, st)
	defer r.Close()
	now := time.Now()
	const workers = 16
	// These chains are guaranteed admitted; concurrent observations may fall
	// on either side of Close. Neither set may be double-counted.
	for i := 0; i < workers; i++ {
		r.Observe(closeEvent(fmt.Sprintf("seed-%d", i), now))
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(3)
		go func(i int) { defer wg.Done(); <-start; r.Observe(closeEvent(fmt.Sprintf("racing-%d", i), now)) }(i)
		go func() {
			defer wg.Done()
			<-start
			if err := r.Tick(now.Add(2 * time.Second)); err != nil && !errors.Is(err, ErrClosed) {
				t.Error(err)
			}
		}()
		go func() {
			defer wg.Done()
			<-start
			if err := r.Close(); err != nil {
				t.Error(err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if chains := acc.FlushAll(); len(chains) != 0 {
		t.Fatalf("unflushed chains: %v", chains)
	}
	reopened, err := NewStore(Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	rows, err := reopened.Shapes("shop")
	if err != nil || len(rows) != 1 {
		t.Fatalf("shapes=%+v, err=%v", rows, err)
	}
	if rows[0].Count < workers || rows[0].Count > 2*workers {
		t.Fatalf("lost or duplicate persistence: count=%d", rows[0].Count)
	}
}

var errTestWrite = errors.New("test write failure")
var errTestClose = errors.New("test close failure")

// A driver fault lets us verify both underlying errors survive Close while
// every drained chain is attempted and the store is closed exactly once.
type closeFaultConnector struct{ writes, closes atomic.Int32 }

func (c *closeFaultConnector) Connect(context.Context) (driver.Conn, error) {
	return &closeFaultConn{c}, nil
}
func (c *closeFaultConnector) Driver() driver.Driver { return closeFaultDriver{c} }

type closeFaultDriver struct{ c *closeFaultConnector }

func (d closeFaultDriver) Open(string) (driver.Conn, error) { return d.c.Connect(context.Background()) }

type closeFaultConn struct{ c *closeFaultConnector }

func (c *closeFaultConn) Prepare(string) (driver.Stmt, error) {
	c.c.writes.Add(1)
	return nil, errTestWrite
}
func (c *closeFaultConn) Begin() (driver.Tx, error) { c.c.writes.Add(1); return nil, errTestWrite }
func (c *closeFaultConn) Close() error              { c.c.closes.Add(1); return errTestClose }

func TestRecorderClosePreservesAllErrors(t *testing.T) {
	connector := &closeFaultConnector{}
	db := sql.OpenDB(connector)
	defer db.Close()
	if err := db.Ping(); err != nil {
		t.Fatal(err)
	}
	acc := NewAccumulator(time.Hour)
	r := New(acc, &Store{db: db})
	r.Observe(closeEvent("one", time.Now()))
	r.Observe(closeEvent("two", time.Now()))
	err := r.Close()
	if !errors.Is(err, errTestWrite) || !errors.Is(err, errTestClose) {
		t.Fatalf("Close lost errors: %v", err)
	}
	if again := r.Close(); again != err {
		t.Fatalf("repeated Close changed result: %v vs %v", again, err)
	}
	if connector.writes.Load() != 2 || connector.closes.Load() != 1 {
		t.Fatalf("writes=%d closes=%d", connector.writes.Load(), connector.closes.Load())
	}
	if chains := acc.FlushAll(); len(chains) != 0 {
		t.Fatalf("chains not drained: %v", chains)
	}
	if err := r.Tick(time.Now()); !errors.Is(err, ErrClosed) {
		t.Fatalf("Tick=%v", err)
	}
}
