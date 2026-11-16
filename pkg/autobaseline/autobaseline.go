// Package autobaseline implements a self-configuring detection
// baseline so xhelix can be installed on an arbitrary Linux host
// (Plesk, cPanel, DirectAdmin, raw nginx, Kubernetes worker, …)
// without a human walking the path tree.
//
// State machine
//
//	┌──────────┐  observation_period elapsed  ┌───────────┐
//	│ OBSERVE  │ ────────────────────────────►│  DETECT   │
//	│ (silent) │                              │ (alerting)│
//	└──────────┘                              └───────────┘
//
// In OBSERVE mode every event passing through pkg/pipeline is
// recorded against the binary that produced it — what syscall
// sensors fired, what capabilities were gained, what files were
// written, what outbound endpoints. Nothing alerts. The agent
// emits one heartbeat alert per hour so the operator knows it's
// still in baseline mode.
//
// At the end of the observation window the recorded behaviour
// is sealed into a per-binary profile. Day-1+ traffic flows
// through IsKnown(image, behavior): if the action exactly matches
// what that binary was already seen doing, the event is tagged
// `baseline_known=true` and any rule that opted into
// baseline-suppression treats it as benign.
//
// This is the "noise" axis. It does NOT prove the binary is
// trustworthy — only that the action falls inside its observed
// envelope. Genuinely-novel behaviour from a known-good binary
// still reaches the rules. Tier-1 deterministic facts (canary
// touch, signed-rule shellcode, sudo to root from a www-data
// shell) always alert regardless of baseline state.
//
// This package supersedes hand-curated runtimeallow entries on a
// per-host basis. runtimeallow is still the seed allowlist for
// the OBSERVE window itself (so we don't accidentally treat sudo
// as anomalous before baseline closes).
//
// Honest limits:
//   - An attacker active during OBSERVE poisons the baseline.
//     Mitigation: a) keep the window short (24h default), b) the
//     sealed profile is signed and operator-reviewable via
//     `xhelixctl posture baseline show`.
//   - A binary that does X once on day 0 has X in its profile
//     forever unless the operator re-baselines. We accept this
//     because the alternative (continuous learning) creates a
//     trivial poisoning vector — an attacker patient enough to
//     repeat their action under threshold trains the system to
//     ignore them.
//   - Profile granularity is coarse (per-image, not per-argv).
//     Fine-grained matching is the rules' job.
package autobaseline

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/model"

	_ "modernc.org/sqlite"
)

// Mode is the current state of the autobaseline.
type Mode string

const (
	ModeRecord  Mode = "record"  // diagnostics only: no familiarity, monitoring downgrade, or seal
	ModeObserve Mode = "observe" // recording, suppressing rules
	ModeDetect  Mode = "detect"  // sealed, querying
	ModeOff     Mode = "off"     // feature disabled
)

// Options configures Manager. Zero values pick reasonable
// defaults (24h observation, /var/lib/xhelix/autobaseline.db).
type Options struct {
	Limits          Limits       // zero values use bounded defaults
	ObservationOnly bool         // legacy host-wide records cannot authorize application behavior
	SealGate        func() error // independent learning/incident admission before sealing
	// DBPath is the SQLite file. Empty disables persistence
	// (in-memory only — useful for tests).
	DBPath string
	// Observation is how long OBSERVE mode runs from first
	// startup. Default 24h. Operators on volatile or workload-
	// rotating hosts should set this longer.
	Observation time.Duration
	// SealedAt, if non-zero, forces the manager into DETECT mode
	// using this as the seal timestamp. Loaded from the DB at
	// startup.
	SealedAt time.Time
	// IOCCheck, if set, is called with (sha256, dstIP) before recording
	// a behavior. Returning true means the event carries a known-bad
	// indicator — refuse to baseline and call PoisonAlert.
	IOCCheck func(sha256, dstIP string) bool
	// PoisonAlert is called when IOCCheck returns true. Provides image
	// and reason.
	PoisonAlert func(image, sha256, reason string)
}

// Behavior is the dimension of an event we record + query
// against. Keep small and discriminating; fine-grained payloads
// belong on the event, not in the profile.
type Behavior struct {
	// Action is the dominant verb: "syscall", "cap_gained",
	// "file_write", "outbound", "memfd_run", "child_spawn".
	Action string
	// Detail is the action-specific payload, normalised:
	//   syscall      → syscall name ("execve", "ptrace")
	//   cap_gained   → capability name ("CAP_SYS_ADMIN")
	//   file_write   → directory of target ("/etc/cron.d")
	//   outbound     → versioned exact protocol/IP/port or Unix socket identity
	//   memfd_run    → "" (presence alone is the signal)
	//   child_spawn  → child comm
	Detail string
}

// Manager owns the autobaseline state.
type Manager struct {
	limits        Limits
	memoryBytes   uint64
	behaviors     int
	dropped       uint64
	incomplete    bool
	lossDirty     bool
	loadTruncated bool
	lastDrop      string
	sealGate      func() error
	mu            sync.RWMutex
	mode          Mode
	startAt       time.Time
	sealAt        time.Time
	obsWin        time.Duration
	db            *sql.DB
	memCache      map[string]map[Behavior]*behaviorEntry // image → behavior → count
	shaHistory    map[string]map[string]struct{}         // bare_image → set of SHA256s seen
	dirty         bool
	iocCheck      func(sha256, dstIP string) bool
	poisonAlert   func(image, sha256, reason string)
}

// New constructs a Manager. If opts.DBPath exists and contains a
// sealed profile, the manager starts in DETECT mode; otherwise
// it starts in OBSERVE.
func New(opts Options) (*Manager, error) {
	limits, err := defaultLimits(opts.Limits)
	if err != nil {
		return nil, err
	}
	if opts.Observation == 0 {
		opts.Observation = 24 * time.Hour
	}
	m := &Manager{
		limits:      limits,
		sealGate:    opts.SealGate,
		obsWin:      opts.Observation,
		memCache:    map[string]map[Behavior]*behaviorEntry{},
		shaHistory:  map[string]map[string]struct{}{},
		startAt:     time.Now(),
		iocCheck:    opts.IOCCheck,
		poisonAlert: opts.PoisonAlert,
	}
	if opts.DBPath == "" {
		m.mode = ModeObserve
		if opts.ObservationOnly {
			m.mode = ModeRecord
		}
		return m, nil
	}
	db, err := sql.Open("sqlite", opts.DBPath)
	if err != nil {
		return nil, fmt.Errorf("open autobaseline db: %w", err)
	}
	if err := initSchema(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	m.db = db
	initialized := false
	defer func() {
		if !initialized {
			_ = db.Close()
		}
	}()

	// Reload prior state.
	sealedAt, started, err := loadState(db)
	if err != nil {
		return nil, err
	}
	if !started.IsZero() {
		m.startAt = started
	} else {
		if err := saveState(db, "start_at", m.startAt); err != nil {
			return nil, err
		}
	}
	if !sealedAt.IsZero() {
		m.sealAt = sealedAt
		m.mode = ModeDetect
	} else {
		m.mode = ModeObserve
	}
	var loss string
	if err := db.QueryRow("SELECT value FROM state WHERE key='observation_loss'").Scan(&loss); err != nil && err != sql.ErrNoRows {
		return nil, err
	}
	if loss != "" {
		if loss != "1" {
			return nil, fmt.Errorf("autobaseline: invalid observation-loss metadata")
		}
		m.incomplete = true
		m.lastDrop = "persisted_loss"
	}
	if err := m.loadProfileIntoCache(); err != nil {
		return nil, err
	}
	if opts.ObservationOnly {
		m.mode = ModeRecord
	}
	initialized = true
	return m, nil
}

// Mode returns the current mode. Safe for concurrent callers.
func (m *Manager) Mode() Mode {
	if m == nil {
		return ModeOff
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.mode
}

// Status returns a human-readable summary for xhelixctl.
type Status struct {
	Incomplete             bool
	DroppedObservations    uint64 // encountered drops since this process opened the manager
	MemoryBytes            uint64 // admission accounting, not measured total heap
	Limits                 Limits
	LoadTruncated          bool
	LossPendingPersistence bool
	LastDropReason         string
	Mode                   Mode
	StartedAt              time.Time
	SealAt                 time.Time
	ObservationLeft        time.Duration
	BinariesObserved       int
	BehaviorsTotal         int
}

// Status returns the current snapshot.
func (m *Manager) Status() Status {
	if m == nil {
		return Status{Mode: ModeOff}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := Status{
		Incomplete: m.incomplete, DroppedObservations: m.dropped, MemoryBytes: m.memoryBytes, Limits: m.limits, LoadTruncated: m.loadTruncated, LossPendingPersistence: m.db != nil && m.lossDirty, LastDropReason: m.lastDrop,
		Mode:             m.mode,
		StartedAt:        m.startAt,
		SealAt:           m.sealAt,
		BinariesObserved: len(m.memCache),
	}
	s.BehaviorsTotal = m.behaviors
	if m.mode == ModeObserve {
		elapsed := time.Since(m.startAt)
		if elapsed < m.obsWin {
			s.ObservationLeft = m.obsWin - elapsed
		}
	}
	return s
}

// neverLearnable is the set of Behavior.Action values that must never be
// silenced by the baseline — dangerous behaviors an attacker could exploit
// to hide inside the observation window.
var neverLearnable = map[string]struct{}{
	"memfd_spawn":  {},
	"mprotect_rwx": {},
	"bpf_syscall":  {},
	"mod_load":     {},
	"ptrace":       {},
	"uid0":         {},
	"shell_socket": {},
}

// Observe records one (image, behavior) pair. Cheap and lock-
// guarded — safe to call from the hot pipeline path. No-op when
// image is empty or mode is DETECT/OFF.
func (m *Manager) Observe(image string, b Behavior) {
	if m == nil {
		return
	}
	if mode := m.Mode(); mode != ModeObserve && mode != ModeRecord {
		return
	}
	if image == "" {
		return
	}
	if !m.validKey(image, b) {
		m.mu.Lock()
		if m.mode == ModeObserve || m.mode == ModeRecord {
			m.markDropLocked("key_size")
		}
		m.mu.Unlock()
		return
	}
	if m.RejectIOC(image, b) {
		return
	}
	var poisonImage, poisonSHA, poisonReason string
	m.mu.Lock()
	defer func() {
		m.mu.Unlock()
		if poisonReason != "" && m.poisonAlert != nil {
			m.poisonAlert(poisonImage, poisonSHA, poisonReason)
		}
	}()
	if m.mode != ModeObserve && m.mode != ModeRecord {
		return
	}
	if image == "" {
		return
	}
	// Strip argv that sometimes sneaks in via Image.
	fields := strings.Fields(image)
	if len(fields) == 0 {
		return
	}
	image = fields[0]

	// Never baseline dangerous behaviors that an attacker could exploit
	// to hide inside the observation window.
	if _, denied := neverLearnable[b.Action]; denied {
		return
	}

	entry, ok := m.admitKeyLocked(image, b)
	if !ok {
		return
	}
	if entry.pending >= uint64(1<<63-1) {
		m.markDropLocked("counter_limit")
		return
	}
	entry.pending++
	m.dirty = true

	// Detect binary swap: same bare image, different SHA256.
	if idx := strings.Index(image, "|sha:"); idx >= 0 {
		bare := image[:idx]
		sha := image[idx+5:]
		if sha != "" {
			if len(m.shaHistory[bare]) > 1 && m.poisonAlert != nil {
				poisonImage, poisonSHA, poisonReason = strings.Clone(bare), strings.Clone(sha), "sha_changed_for_image: multiple SHAs seen during observe window"
			}
		}
	}
}

// IsKnown returns true if (image, behavior) is in the sealed
// profile. Always false in OBSERVE or OFF mode — callers must
// gate on Mode() == ModeDetect when using this for suppression.
func (m *Manager) IsKnown(image string, b Behavior) bool {
	if m == nil {
		return false
	}
	if !m.validKey(image, b) {
		return false
	}
	if bad, _, _ := m.matchIOC(image, b); bad {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.mode != ModeDetect || m.incomplete {
		return false
	}
	bs, ok := m.memCache[image]
	if !ok {
		return false
	}
	_, ok = bs[b]
	return ok
}

// Tick is called periodically by the daemon. It seals the
// observation window when the elapsed time exceeds Observation,
// and flushes dirty cache rows to disk regardless of mode.
func (m *Manager) Tick(ctx context.Context) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	// Persist any pending observations.
	if m.dirty && m.db != nil {
		if err := m.flushLocked(ctx); err != nil {
			return err
		}
		m.dirty = false
	}

	// Auto-seal if the window has elapsed.
	if m.mode == ModeObserve && time.Since(m.startAt) >= m.obsWin {
		return m.sealLocked()
	}
	return nil
}

// ForceSeal closes the observation window immediately. Used by
// `xhelixctl posture baseline seal` for operators who want to
// shorten the window after a clean observation period.
func (m *Manager) ForceSeal(ctx context.Context) error {
	if m == nil {
		return errors.New("autobaseline: nil manager")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.mode == ModeDetect {
		return errors.New("autobaseline: already sealed")
	}
	if m.dirty && m.db != nil {
		if err := m.flushLocked(ctx); err != nil {
			return err
		}
		m.dirty = false
	}
	return m.sealLocked()
}

// Publish the transition only after the durable seal succeeds.
func (m *Manager) sealLocked() error {
	if m.incomplete {
		return fmt.Errorf("autobaseline: incomplete observations cannot be sealed")
	}
	if m.mode == ModeRecord {
		return fmt.Errorf("diagnostic host-wide records cannot authorize application behavior; use reviewed scoped envelopes")
	}
	if m.sealGate != nil {
		if err := m.sealGate(); err != nil {
			return err
		}
	}
	sealedAt := time.Now()
	if m.db != nil {
		if err := saveState(m.db, "sealed_at", sealedAt); err != nil {
			return err
		}
	}
	m.sealAt, m.mode = sealedAt, ModeDetect
	return nil
}

// ReviewEntry is one row in the pre-seal review report.
type ReviewEntry struct {
	Image     string
	Action    string
	Detail    string
	Hits      int64
	FirstSeen time.Time
	LastSeen  time.Time
}

// Review returns all recorded behaviors for operator review.
// Returns an error if the DB is not open.
func (m *Manager) Review(ctx context.Context) ([]ReviewEntry, error) {
	if m == nil || m.db == nil {
		return nil, errors.New("autobaseline: no persistent store")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rows, err := m.boundedProfileRows(ctx, true)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReviewEntry
	var reviewBytes uint64
	for rows.Next() {
		if len(out) >= m.limits.MaxBehaviors {
			return nil, fmt.Errorf("autobaseline: review row limit exceeded")
		}
		var e ReviewEntry
		var image, action, detail sql.NullString
		var fs, ls int64
		if err := rows.Scan(&image, &action, &detail, &e.Hits, &fs, &ls); err != nil {
			return nil, err
		}
		if !image.Valid || !action.Valid || !detail.Valid {
			return nil, fmt.Errorf("autobaseline: review key size exceeded")
		}
		e.Image, e.Action, e.Detail = image.String, action.String, detail.String
		cost := uint64(256 + len(e.Image) + len(e.Action) + len(e.Detail))
		if cost > m.limits.MaxBytes-reviewBytes {
			return nil, fmt.Errorf("autobaseline: review byte limit exceeded")
		}
		reviewBytes += cost
		if fs != 0 {
			e.FirstSeen = time.Unix(fs, 0)
		}
		if ls != 0 {
			e.LastSeen = time.Unix(ls, 0)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// Close persists and releases the DB.
func (m *Manager) Close() error {
	if m == nil || m.db == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dirty {
		if err := m.flushLocked(context.Background()); err != nil {
			return err
		}
	}
	return m.db.Close()
}

// ImageKey returns the unit of normality we profile against. When
// exe_sha256 is present, it is appended as "|sha:<hex>" so a binary
// swap at the same path is treated as a different profile entry.
// Heartbeat + identity events bind by sensor so they aggregate
// instead of fanning out per-uid.
func ImageKey(e model.Event) string {
	base := imageBase(e)
	if sha := e.Tags["exe_sha256"]; sha != "" {
		return base + "|sha:" + sha
	}
	return base
}

// imageBase returns the bare image identifier without SHA.
func imageBase(e model.Event) string {
	if e.Image != "" {
		return e.Image
	}
	if p := e.Tags["path"]; p != "" {
		return p
	}
	if e.Comm != "" {
		return "comm:" + e.Comm
	}
	return "sensor:" + e.Sensor
}

// EventToBehavior projects a model.Event onto a Behavior, or
// returns ok=false if the event isn't baseline-relevant.
//
// Match table grounded in real production tag shapes captured from
// the plesk.douxl.com hot store (P-AB.6, 2026-05-21):
//
//	sensor          kind / tag         → Behavior.Action / Detail
//	──────────────────────────────────────────────────────────────
//	ebpf.cap        kind=cap_set       → cap_set       cap_effective hex
//	ebpf.proc       kind=proc_spawn    → spawn         basename(path) or comm
//	ebpf.proc       from_memfd=true    → memfd_spawn   basename(path)
//	ebpf.proc       mprotect_rwx=true  → mprotect_rwx  (no detail)
//	ebpf.proc       ptrace_attach=true → ptrace        comm
//	ebpf.proc       uid0_transition    → uid0          (no detail)
//	ebpf.proc       stdin/stdout_socket→ shell_socket  (no detail)
//	ebpf.net        kind=net_bind      → net_bind      port
//	ebpf.net        kind=net_connect   → net_connect   exact endpoint (v2)
//	ebpf.net        outbound=true      → outbound      exact endpoint (v2)
//	ebpf.ssl        kind=ssl_*         → (skip; presence is not authorization)
//	ebpf            mod_load=true      → mod_load      (no detail)
//	ebpf            bpf_syscall=true   → bpf_syscall   (no detail)
//	fim             tags["path"] set   → file_write    dir(path)
//	identity.sshd   outcome=success    → auth_ok       user
//	identity.sshd   outcome=failure    → auth_fail     user
//	heartbeat       —                  → (skip)
//	test.synthetic  —                  → (skip)
//
// Returning ok=false means "this event isn't behaviour-shaped" —
// the pipeline still tags baseline_observing/known and the gate
// still runs; we just don't add a row to the profile.
func EventToBehavior(e model.Event) (Behavior, bool) {
	tags := e.Tags
	// Always skip pure-noise sensors.
	switch e.Sensor {
	case "heartbeat", "test.synthetic":
		return Behavior{}, false
	}

	// Behaviour-bearing tag bits applied via OR so a single event
	// can carry multiple signals; we pick the most-specific one.
	if tags["mprotect_rwx"] == "true" {
		return Behavior{Action: "mprotect_rwx"}, true
	}
	if tags["uid0_transition"] == "true" {
		return Behavior{Action: "uid0"}, true
	}
	if tags["ptrace_attach"] == "true" {
		return Behavior{Action: "ptrace", Detail: e.Comm}, true
	}
	if tags["mod_load"] == "true" {
		return Behavior{Action: "mod_load"}, true
	}
	if tags["bpf_syscall"] == "true" {
		return Behavior{Action: "bpf_syscall"}, true
	}
	if tags["stdin_is_socket"] == "true" || tags["stdout_is_socket"] == "true" {
		return Behavior{Action: "shell_socket"}, true
	}
	if tags["from_memfd"] == "true" {
		return Behavior{Action: "memfd_spawn", Detail: shortPath(tags["path"], e.Comm)}, true
	}

	// Sensor-keyed projections.
	switch e.Sensor {
	case "ebpf.cap":
		if k := tags["kind"]; k == "cap_set" || k == "cap_gain" {
			detail := tags["cap_effective"]
			if detail == "" {
				detail = tags["capability"]
			}
			return Behavior{Action: "cap_set", Detail: detail}, true
		}
	case "ebpf.proc":
		// Exit events are silent — they have no behaviour signal we
		// haven't already captured at spawn time.
		if tags["kind"] == "proc_exit" {
			return Behavior{}, false
		}
		return Behavior{Action: "spawn", Detail: shortPath(tags["path"], e.Comm)}, true
	case "ebpf.net":
		switch tags["kind"] {
		case "net_bind":
			return Behavior{Action: "net_bind", Detail: tags["dst_port"]}, true
		case "net_connect":
			return networkBehavior("net_connect", tags)
		}
		if tags["outbound"] == "true" {
			return networkBehavior("outbound", tags)
		}
	case "ebpf.ssl":
		// TLS presence does not identify a destination or operation.
		return Behavior{}, false
	case "fim":
		if p := tags["path"]; p != "" {
			return Behavior{Action: "file_write", Detail: filepath.Dir(p)}, true
		}
	case "identity.sshd":
		user := tags["user"]
		if tags["outcome"] == "success" {
			return Behavior{Action: "auth_ok", Detail: user}, true
		}
		if tags["outcome"] == "failure" {
			return Behavior{Action: "auth_fail", Detail: user}, true
		}
	}
	return Behavior{}, false
}

// Missing destination identity must never produce a suppressible match.
// Versioned exact IP keys deliberately do not match legacy port-only rows.
func networkBehavior(action string, tags map[string]string) (Behavior, bool) {
	if socket := tags["dst_socket"]; socket != "" {
		return Behavior{Action: action, Detail: "v2:unix:" + socket}, true
	}
	ip := net.ParseIP(tags["dst_ip"])
	port, err := strconv.Atoi(tags["dst_port"])
	if ip == nil || err != nil || port < 1 || port > 65535 {
		return Behavior{}, false
	}
	protocol := tags["protocol"]
	if protocol == "" {
		protocol = "unknown"
	}
	return Behavior{Action: action, Detail: "v2:" + protocol + ":" + net.JoinHostPort(ip.String(), strconv.Itoa(port))}, true
}

// shortPath returns the basename of p, or fallback if p is empty.
// Keeps profile rows readable.
func shortPath(p, fallback string) string {
	if p == "" {
		return fallback
	}
	return filepath.Base(p)
}

// ─────────────────────────── persistence ───────────────────────────

func initSchema(db *sql.DB) error {
	const ddl = `
CREATE TABLE IF NOT EXISTS state (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS profile (
  image        TEXT NOT NULL,
  action       TEXT NOT NULL,
  detail       TEXT NOT NULL,
  hits         INTEGER NOT NULL DEFAULT 0,
  first_seen   INTEGER NOT NULL DEFAULT 0,
  last_seen    INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (image, action, detail)
);
CREATE INDEX IF NOT EXISTS profile_image_idx ON profile(image);
`
	if _, err := db.Exec(ddl); err != nil {
		return err
	}
	// Migration: add timeline columns if absent (existing DBs won't have them).
	for _, col := range []string{
		`ALTER TABLE profile ADD COLUMN first_seen INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE profile ADD COLUMN last_seen  INTEGER NOT NULL DEFAULT 0`,
	} {
		_, _ = db.Exec(col) // ignore error — column already exists on new DBs
	}
	return nil
}

func saveState(db *sql.DB, key string, t time.Time) error {
	_, err := db.Exec(
		`INSERT INTO state(key,value) VALUES(?,?)
		 ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
		key, t.UTC().Format(time.RFC3339Nano),
	)
	return err
}

func loadState(db *sql.DB) (sealedAt, startedAt time.Time, err error) {
	rows, err := db.Query(`SELECT key, value FROM state`)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return time.Time{}, time.Time{}, err
		}
		t, perr := time.Parse(time.RFC3339Nano, v)
		if perr != nil {
			continue
		}
		switch k {
		case "sealed_at":
			sealedAt = t
		case "start_at":
			startedAt = t
		}
	}
	return sealedAt, startedAt, rows.Err()
}

func (m *Manager) flushLocked(ctx context.Context) error {
	// Keep ownership of the connection through failed COMMIT cleanup. SQLite
	// can leave a deferred-constraint transaction open after Commit returns an
	// error, while database/sql has already marked the Tx done.
	conn, err := m.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if m.lossDirty {
		if _, err := tx.ExecContext(ctx, "INSERT INTO state(key,value) VALUES('observation_loss','1') ON CONFLICT(key) DO UPDATE SET value=excluded.value"); err != nil {
			return err
		}
	}
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO profile(image, action, detail, hits, first_seen, last_seen)
		VALUES(?,?,?,?,?,?)
		ON CONFLICT(image, action, detail) DO UPDATE SET
		  hits = hits + excluded.hits,
		  first_seen = CASE WHEN first_seen=0 THEN excluded.first_seen ELSE first_seen END,
		  last_seen  = excluded.last_seen`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	defer stmt.Close()
	nowUnix := time.Now().Unix()
	for img, bs := range m.memCache {
		for b, entry := range bs {
			n := entry.pending
			if n == 0 {
				continue
			}
			if _, err := stmt.ExecContext(ctx, img, b.Action, b.Detail, n, nowUnix, nowUnix); err != nil {
				_ = tx.Rollback()
				return err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		_, cleanupErr := conn.ExecContext(context.Background(), "ROLLBACK")
		if cleanupErr != nil {
			return errors.Join(err, fmt.Errorf("rollback failed commit: %w", cleanupErr))
		}
		return err
	}
	m.lossDirty = false
	// Counters are pending deltas: preserve them on every transaction failure.
	for _, bs := range m.memCache {
		for _, entry := range bs {
			entry.pending = 0
		}
	}
	return nil
}

// boundedProfileRows avoids transferring oversized strings into the Go cache.
// SQLite's own page/query memory is outside the admission accounting budget.
func (m *Manager) boundedProfileRows(ctx context.Context, withTimeline bool) (*sql.Rows, error) {
	columns := "CASE WHEN length(CAST(image AS BLOB)) BETWEEN 1 AND ? THEN image END, CASE WHEN length(CAST(action AS BLOB)) BETWEEN 1 AND ? THEN action END, CASE WHEN length(CAST(detail AS BLOB))<=? THEN detail END"
	if withTimeline {
		columns += ",hits,first_seen,last_seen"
	}
	return m.db.QueryContext(ctx, "SELECT "+columns+" FROM profile ORDER BY image,action,detail LIMIT ?", m.limits.MaxImageBytes, m.limits.MaxActionBytes, m.limits.MaxDetailBytes, m.limits.MaxBehaviors+1)
}

func (m *Manager) loadProfileIntoCache() error {
	rows, err := m.boundedProfileRows(context.Background(), false)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var img, action, detail sql.NullString
		if err := rows.Scan(&img, &action, &detail); err != nil {
			return err
		}
		if !img.Valid || !action.Valid || !detail.Valid {
			m.markDropLocked("load_key_size")
			m.loadTruncated = true
			break
		}
		if _, ok := m.admitKeyLocked(img.String, Behavior{Action: action.String, Detail: detail.String}); !ok {
			m.loadTruncated = true
			break
		}
	}
	return rows.Err()
}
