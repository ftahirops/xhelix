package domainrep

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// OracleResult is one resolver-oracle verdict for one name.
type OracleResult struct {
	Oracle    string    `json:"oracle"`
	Blocked   bool      `json:"blocked"`
	Signature string    `json:"signature,omitempty"` // which vendor signature matched
	Reason    string    `json:"reason,omitempty"`    // vendor-supplied reason (NextDNS logs API, DBL code)
	Error     string    `json:"error,omitempty"`
	Cached    bool      `json:"cached,omitempty"`
	At        time.Time `json:"at"`
}

// oracle is a network verdict source. check must only ever be handed
// names the host actually resolved (see package doc, Privacy).
type oracle interface {
	id() string
	check(ctx context.Context, name string) OracleResult
	// selfTest returns a name the vendor documents as always blocked and
	// a control name that must not be blocked.
	selfTest() (blocked, control string)
}

// ---- filtered / unfiltered DoH pair ------------------------------------

type pairOracle struct {
	name       string
	filtered   *dohClient
	unfiltered *dohClient
	classify   func(f, u dnsAnswer) (bool, string)
	testName   string
	// reason, when set, fetches a vendor reason for a blocked name.
	reason func(ctx context.Context, name string) string
}

func (p *pairOracle) id() string                          { return p.name }
func (p *pairOracle) selfTest() (blocked, control string) { return p.testName, "example.com" }

func (p *pairOracle) check(ctx context.Context, name string) OracleResult {
	res := OracleResult{Oracle: p.name}
	var f, u dnsAnswer
	var ferr, uerr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); f, ferr = p.filtered.query(ctx, name, dnsmessage.TypeA) }()
	go func() { defer wg.Done(); u, uerr = p.unfiltered.query(ctx, name, dnsmessage.TypeA) }()
	wg.Wait()
	if ferr != nil || uerr != nil {
		if ferr == nil {
			ferr = uerr
		}
		res.Error = ferr.Error()
		return res
	}
	res.Blocked, res.Signature = p.classify(f, u)
	if res.Blocked && p.reason != nil {
		res.Reason = p.reason(ctx, name)
	}
	return res
}

func edeSuffix(a dnsAnswer, want int) string {
	if a.EDE == want {
		return fmt.Sprintf("+ede%d", want)
	}
	return ""
}

// classifyQuad9: a Quad9 block is NXDOMAIN with no SOA in authority
// (EDE 17 "Filtered" when present) while 9.9.9.10 resolves the name. A
// genuinely non-existent name is NXDOMAIN *with* SOA on both. Verified
// live 2026-11-29 with isitblocked.org.
func classifyQuad9(f, u dnsAnswer) (bool, string) {
	if f.RCode != dnsmessage.RCodeNameError || !u.resolves() {
		return false, ""
	}
	if !f.HasSOA {
		return true, "nxdomain_no_soa" + edeSuffix(f, 17)
	}
	if f.EDE == 17 {
		return true, "nxdomain+ede17"
	}
	return false, ""
}

// classifyCloudflare: 1.1.1.2 sinkholes blocked names to 0.0.0.0 (EDE
// 16 "Censored") while 1.1.1.1 resolves them. Verified live 2026-11-29
// with malware.testcategory.com.
func classifyCloudflare(f, u dnsAnswer) (bool, string) {
	if f.sinkholed() && u.resolves() {
		return true, "sinkhole_0.0.0.0" + edeSuffix(f, 16)
	}
	return false, ""
}

// classifyNextDNS: NextDNS has no unfiltered twin, so the comparison
// side is another vendor's unfiltered resolver. Blocked = sinkhole
// (0.0.0.0 / ::) or NXDOMAIN-without-SOA while the comparison resolves.
// NOT live-verified (no profile available during development).
func classifyNextDNS(f, u dnsAnswer) (bool, string) {
	if !u.resolves() {
		return false, ""
	}
	if f.sinkholed() {
		return true, "sinkhole_unspecified"
	}
	if f.RCode == dnsmessage.RCodeNameError && !f.HasSOA {
		return true, "nxdomain_no_soa"
	}
	return false, ""
}

// nextDNSReason queries the NextDNS logs API for the newest entry about
// name and returns its block reason(s). Best effort; "" on any error.
func nextDNSReason(client *http.Client, base, profile, apiKey string) func(context.Context, string) string {
	return func(ctx context.Context, name string) string {
		u := fmt.Sprintf("%s/profiles/%s/logs?search=%s&limit=5", strings.TrimSuffix(base, "/"), url.PathEscape(profile), url.QueryEscape(name))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return ""
		}
		req.Header.Set("X-Api-Key", apiKey)
		resp, err := client.Do(req)
		if err != nil {
			return ""
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return ""
		}
		var body struct {
			Data []struct {
				Domain  string `json:"domain"`
				Status  string `json:"status"`
				Reasons []struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				} `json:"reasons"`
			} `json:"data"`
		}
		if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body) != nil {
			return ""
		}
		for _, d := range body.Data {
			if !strings.EqualFold(strings.TrimSuffix(d.Domain, "."), name) || len(d.Reasons) == 0 {
				continue
			}
			var rs []string
			for _, r := range d.Reasons {
				rs = append(rs, r.Name)
			}
			return strings.Join(rs, ",")
		}
		return ""
	}
}

// ---- Spamhaus DBL via DQS (key-gated) ----------------------------------

// dblOracle queries <name>.<key>.dbl.dq.spamhaus.net. A listing answers
// 127.0.1.x; 127.255.255.x are error codes (bad key, public resolver,
// rate limit) and are reported as errors, never as blocks. This is an
// explicit-listing service, so no filtered/unfiltered pair is needed.
type dblOracle struct {
	key    string
	lookup func(ctx context.Context, host string) ([]string, error)
}

func (d *dblOracle) id() string                          { return "spamhaus_dbl" }
func (d *dblOracle) selfTest() (blocked, control string) { return "dbltest.com", "example.com" }

var dblCodes = map[string]string{
	"127.0.1.2": "spam", "127.0.1.4": "phish", "127.0.1.5": "malware", "127.0.1.6": "botnet_c2",
	"127.0.1.102": "abused_legit_spam", "127.0.1.103": "abused_spammed_redirector", "127.0.1.104": "abused_legit_phish",
	"127.0.1.105": "abused_legit_malware", "127.0.1.106": "abused_legit_botnet_c2",
}

func (d *dblOracle) check(ctx context.Context, name string) OracleResult {
	res := OracleResult{Oracle: d.id()}
	addrs, err := d.lookup(ctx, name+"."+d.key+".dbl.dq.spamhaus.net")
	if err != nil {
		var dnsErr *net.DNSError
		if ok := asDNSError(err, &dnsErr); ok && dnsErr.IsNotFound {
			return res
		}
		res.Error = redact(err.Error(), map[string]string{"k": d.key})
		return res
	}
	for _, a := range addrs {
		if strings.HasPrefix(a, "127.255.255.") {
			res.Error = "dqs error code " + a
			return res
		}
		if c, ok := dblCodes[a]; ok {
			res.Blocked = true
			res.Signature = "dbl_" + a
			res.Reason = c
		}
	}
	return res
}

func asDNSError(err error, target **net.DNSError) bool {
	e, ok := err.(*net.DNSError)
	if ok {
		*target = e
	}
	return ok
}

// ---- rate limiting -------------------------------------------------------

type bucket struct {
	mu     sync.Mutex
	rate   float64 // tokens per second
	burst  float64
	tokens float64
	last   time.Time
}

func newBucket(qps float64, burst int) *bucket {
	if qps <= 0 {
		qps = 1
	}
	if burst < 1 {
		burst = 1
	}
	return &bucket{rate: qps, burst: float64(burst), tokens: float64(burst), last: time.Now()}
}

// reserve takes a token if available, else returns how long to wait.
func (b *bucket) reserve() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	b.tokens += now.Sub(b.last).Seconds() * b.rate
	if b.tokens > b.burst {
		b.tokens = b.burst
	}
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return 0
	}
	return time.Duration((1 - b.tokens) / b.rate * float64(time.Second))
}

func (b *bucket) wait(ctx context.Context) error {
	for {
		d := b.reserve()
		if d == 0 {
			return nil
		}
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// ---- result cache ---------------------------------------------------------

type cacheEntry struct {
	r   OracleResult
	exp time.Time
}

type resultCache struct {
	mu  sync.Mutex
	m   map[string]cacheEntry
	max int
}

func (c *resultCache) get(key string, now time.Time) (OracleResult, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[key]
	if !ok || now.After(e.exp) {
		return OracleResult{}, false
	}
	return e.r, true
}

func (c *resultCache) put(key string, r OracleResult, exp time.Time, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= c.max {
		for k, e := range c.m {
			if now.After(e.exp) {
				delete(c.m, k)
			}
		}
		for k := range c.m {
			if len(c.m) < c.max*9/10 {
				break
			}
			delete(c.m, k) // map order is random: cheap random eviction
		}
	}
	c.m[key] = cacheEntry{r: r, exp: exp}
}

func (c *resultCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}

// ---- oracle set -----------------------------------------------------------

// Oracle self-test states.
const (
	// OraclePending: no conclusive self-test yet (not run, or the last one
	// hit a query/transport error). The oracle is not queried; the self-test
	// is retried on selfTestBackoff.
	OraclePending = "pending"
	OracleOK      = "ok"
	// OracleFailed: the last self-test got a classification mismatch (test
	// name not blocked, or the control blocked). Disabled until the next
	// passing self-test at the normal interval.
	OracleFailed = "failed"
)

// selfTestBackoff is the retry schedule after a self-test query/transport
// error (e.g. no network yet at boot). After the last step the normal
// SelfTestInterval applies.
var selfTestBackoff = []time.Duration{30 * time.Second, 2 * time.Minute, 10 * time.Minute}

// OracleStatus is the operator view of one oracle.
type OracleStatus struct {
	Name           string    `json:"name"`
	State          string    `json:"state"`
	LastSelfTest   time.Time `json:"last_self_test,omitempty"`
	SelfTestDetail string    `json:"self_test_detail,omitempty"`
	// NextSelfTest is when the self-test runs again; SelfTestRetries counts
	// consecutive self-tests that ended in a query/transport error.
	NextSelfTest    time.Time `json:"next_self_test,omitempty"`
	SelfTestRetries int       `json:"self_test_retries,omitempty"`
	Queries         uint64    `json:"queries"`
	Blocks          uint64    `json:"blocks"`
	Errors          uint64    `json:"errors"`
}

type oracleState struct {
	o       oracle
	limiter *bucket

	mu         sync.Mutex
	state      string
	lastTest   time.Time
	testDetail string
	nextTest   time.Time // zero = due now
	retries    int       // consecutive self-tests ending in a query error

	queries, blocks, errs atomic.Uint64
}

func (s *oracleState) getState() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

type oracleSet struct {
	states        []*oracleState
	global        *bucket
	cache         *resultCache
	ttl           time.Duration
	errTTL        time.Duration
	timeout       time.Duration
	selfTestEvery time.Duration
	queue         chan string
	dropped       atomic.Uint64
	// pending holds names queued or being checked, so a repeated (chatty or
	// DGA-flood) name occupies at most one queue slot. Bounded by the queue
	// capacity plus the one name the worker holds.
	pendingMu sync.Mutex
	pending   map[string]struct{}
	inflight  sync.Map
	log       *slog.Logger
	now       func() time.Time
}

func (set *oracleSet) cacheKey(o oracle, name string) string { return o.id() + "|" + name }

// cached returns cached verdicts only; never touches the network.
func (set *oracleSet) cached(name string) []OracleResult {
	if set == nil {
		return nil
	}
	now := set.now()
	var out []OracleResult
	for _, s := range set.states {
		if s.getState() != OracleOK {
			continue
		}
		if r, ok := set.cache.get(set.cacheKey(s.o, name), now); ok {
			r.Cached = true
			out = append(out, r)
		}
	}
	return out
}

// query performs one rate-limited network check (bypassing the cache).
func (set *oracleSet) query(ctx context.Context, s *oracleState, name string) OracleResult {
	if err := set.global.wait(ctx); err != nil {
		return OracleResult{Oracle: s.o.id(), Error: err.Error()}
	}
	if err := s.limiter.wait(ctx); err != nil {
		return OracleResult{Oracle: s.o.id(), Error: err.Error()}
	}
	c, cancel := context.WithTimeout(ctx, set.timeout)
	defer cancel()
	r := s.o.check(c, name)
	r.At = set.now()
	s.queries.Add(1)
	if r.Error != "" {
		s.errs.Add(1)
	}
	if r.Blocked {
		s.blocks.Add(1)
	}
	return r
}

// check returns a verdict from every healthy oracle, from cache when
// fresh, else from the network (rate-limited; may block up to ctx).
func (set *oracleSet) check(ctx context.Context, name string) []OracleResult {
	if set == nil {
		return nil
	}
	var out []OracleResult
	for _, s := range set.states {
		if s.getState() != OracleOK {
			continue
		}
		key := set.cacheKey(s.o, name)
		if r, ok := set.cache.get(key, set.now()); ok {
			r.Cached = true
			out = append(out, r)
			continue
		}
		r := set.query(ctx, s, name)
		ttl := set.ttl
		if r.Error != "" {
			ttl = set.errTTL
		}
		if ctx.Err() == nil {
			set.cache.put(key, r, set.now().Add(ttl), set.now())
		}
		out = append(out, r)
	}
	return out
}

// enqueue schedules an async check; drops (and counts) when the queue is
// full so the event path never blocks on the network. A name that is
// already queued/in flight, or freshly cached by every healthy oracle, is
// skipped without consuming a slot.
func (set *oracleSet) enqueue(name string) {
	if set == nil || set.freshlyCached(name) {
		return
	}
	set.pendingMu.Lock()
	if set.pending == nil {
		set.pending = map[string]struct{}{}
	}
	if _, dup := set.pending[name]; dup {
		set.pendingMu.Unlock()
		return
	}
	set.pending[name] = struct{}{}
	set.pendingMu.Unlock()
	select {
	case set.queue <- name:
	default:
		set.donePending(name)
		set.dropped.Add(1)
	}
}

func (set *oracleSet) donePending(name string) {
	set.pendingMu.Lock()
	delete(set.pending, name)
	set.pendingMu.Unlock()
}

// freshlyCached reports whether at least one oracle is healthy and every
// healthy oracle holds an unexpired verdict for name.
func (set *oracleSet) freshlyCached(name string) bool {
	now := set.now()
	healthy := false
	for _, s := range set.states {
		if s.getState() != OracleOK {
			continue
		}
		healthy = true
		if _, ok := set.cache.get(set.cacheKey(s.o, name), now); !ok {
			return false
		}
	}
	return healthy
}

func (set *oracleSet) needsQuery(name string) bool {
	now := set.now()
	for _, s := range set.states {
		if s.getState() != OracleOK {
			continue
		}
		if _, ok := set.cache.get(set.cacheKey(s.o, name), now); !ok {
			return true
		}
	}
	return false
}

func (set *oracleSet) worker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case name := <-set.queue:
			if !set.needsQuery(name) {
				set.donePending(name)
				continue
			}
			if _, busy := set.inflight.LoadOrStore(name, struct{}{}); busy {
				set.donePending(name)
				continue
			}
			set.check(ctx, name)
			set.inflight.Delete(name)
			set.donePending(name)
		}
	}
}

// selfTest runs the vendor self-test for every oracle now.
func (set *oracleSet) selfTest(ctx context.Context) {
	for _, s := range set.states {
		set.selfTestOne(ctx, s)
	}
}

// selfTestDue runs the self-test for every oracle whose next attempt is due.
func (set *oracleSet) selfTestDue(ctx context.Context) {
	now := set.now()
	for _, s := range set.states {
		s.mu.Lock()
		due := !now.Before(s.nextTest)
		s.mu.Unlock()
		if due {
			set.selfTestOne(ctx, s)
		}
	}
}

// nextSelfTestIn is how long until the earliest oracle self-test is due
// (never less than one second, so a clock oddity cannot spin the loop).
func (set *oracleSet) nextSelfTestIn() time.Duration {
	now := set.now()
	wait := set.selfTestEvery
	for _, s := range set.states {
		s.mu.Lock()
		if d := s.nextTest.Sub(now); d < wait {
			wait = d
		}
		s.mu.Unlock()
	}
	if wait < time.Second {
		wait = time.Second
	}
	return wait
}

// selfTestLoop runs due self-tests until ctx ends.
func (set *oracleSet) selfTestLoop(ctx context.Context) {
	for {
		set.selfTestDue(ctx)
		t := time.NewTimer(set.nextSelfTestIn())
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// selfTestOne runs one oracle's vendor test: the documented test name must
// be classified blocked and the control name must not. A classification
// mismatch marks the oracle failed until the next passing self-test at the
// normal interval. A query/transport error is inconclusive: the oracle stays
// (or becomes) pending and is retried on selfTestBackoff.
func (set *oracleSet) selfTestOne(ctx context.Context, s *oracleState) {
	blockedName, control := s.o.selfTest()
	rb := set.query(ctx, s, blockedName)
	rc := set.query(ctx, s, control)
	if ctx.Err() != nil {
		return
	}
	state, detail := OracleOK, fmt.Sprintf("%s blocked (%s); %s not blocked", blockedName, rb.Signature, control)
	queryErr := rb.Error != "" || rc.Error != ""
	switch {
	case queryErr:
		state, detail = OraclePending, fmt.Sprintf("query error: %s%s", rb.Error, rc.Error)
	case !rb.Blocked:
		state, detail = OracleFailed, fmt.Sprintf("%s NOT classified blocked", blockedName)
	case rc.Blocked:
		state, detail = OracleFailed, fmt.Sprintf("control %s classified blocked (%s)", control, rc.Signature)
	}
	now := set.now()
	s.mu.Lock()
	prev := s.state
	next := set.selfTestEvery
	if queryErr {
		if s.retries < len(selfTestBackoff) && selfTestBackoff[s.retries] < next {
			next = selfTestBackoff[s.retries]
		}
		s.retries++
		detail = fmt.Sprintf("%s (retry %d in %s)", detail, s.retries, next)
	} else {
		s.retries = 0
	}
	s.state, s.lastTest, s.testDetail, s.nextTest = state, now, detail, now.Add(next)
	s.mu.Unlock()
	if state != prev || queryErr {
		lvl := slog.LevelInfo
		if state != OracleOK {
			lvl = slog.LevelWarn
		}
		set.log.Log(ctx, lvl, "reputation oracle self-test", "oracle", s.o.id(), "state", state, "detail", detail, "next_attempt", now.Add(next))
	}
}

func (set *oracleSet) status() []OracleStatus {
	if set == nil {
		return nil
	}
	out := make([]OracleStatus, 0, len(set.states))
	for _, s := range set.states {
		s.mu.Lock()
		st := OracleStatus{Name: s.o.id(), State: s.state, LastSelfTest: s.lastTest, SelfTestDetail: s.testDetail,
			NextSelfTest: s.nextTest, SelfTestRetries: s.retries}
		s.mu.Unlock()
		st.Queries, st.Blocks, st.Errors = s.queries.Load(), s.blocks.Load(), s.errs.Load()
		out = append(out, st)
	}
	return out
}
