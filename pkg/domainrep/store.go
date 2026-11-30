package domainrep

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// FeedStatus is the operator view of one feed.
type FeedStatus struct {
	Name        string    `json:"name"`
	Category    string    `json:"category"`
	Licence     string    `json:"licence"`
	Note        string    `json:"note,omitempty"`
	URL         string    `json:"url"`
	Enabled     bool      `json:"enabled"`
	OffReason   string    `json:"off_reason,omitempty"`
	Entries     int       `json:"entries"`
	FetchedAt   time.Time `json:"fetched_at,omitempty"`
	LastAttempt time.Time `json:"last_attempt,omitempty"`
	LastError   string    `json:"last_error,omitempty"`
	Loaded      bool      `json:"loaded"`
	Stale       bool      `json:"stale"`
	AgeSeconds  int64     `json:"age_seconds,omitempty"`
}

type feedMeta struct {
	FetchedAt    time.Time `json:"fetched_at"`
	ETag         string    `json:"etag,omitempty"`
	LastModified string    `json:"last_modified,omitempty"`
	Bytes        int64     `json:"bytes"`
	Entries      int       `json:"entries"`
}

type feed struct {
	spec     FeedSpec
	url      string // resolved (auth key substituted)
	interval time.Duration
	data     atomic.Pointer[feedData]

	mu        sync.Mutex
	meta      feedMeta
	lastTry   time.Time
	lastErr   string
	enabled   bool
	offReason string
}

type feedStore struct {
	dir      string
	feeds    []*feed
	client   *http.Client
	log      *slog.Logger
	now      func() time.Time
	opts     parseOpts
	authKeys map[string]string
}

func (s *feedStore) cachePath(f *feed) string { return filepath.Join(s.dir, f.spec.Name+".dat") }
func (s *feedStore) metaPath(f *feed) string  { return filepath.Join(s.dir, f.spec.Name+".meta.json") }

// loadCache restores every enabled feed from its on-disk cache so a
// restart (or an offline host) keeps the last good data.
func (s *feedStore) loadCache() {
	for _, f := range s.feeds {
		if !f.enabled {
			continue
		}
		var m feedMeta
		if b, err := os.ReadFile(s.metaPath(f)); err == nil {
			_ = json.Unmarshal(b, &m)
		}
		path := s.cachePath(f)
		st, err := os.Stat(path)
		if err != nil {
			continue
		}
		fd, err := parseFeedFile(path, f.spec, s.opts)
		if err != nil {
			s.log.Warn("reputation feed cache unreadable", "feed", f.spec.Name, "err", err)
			continue
		}
		if m.FetchedAt.IsZero() {
			m.FetchedAt = st.ModTime()
		}
		f.data.Store(fd)
		f.mu.Lock()
		f.meta = m
		f.meta.Entries = fd.entries
		f.mu.Unlock()
	}
}

const retryBackoff = 15 * time.Minute

func (s *feedStore) due(f *feed, now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.enabled {
		return false
	}
	if f.lastErr != "" && now.Sub(f.lastTry) < retryBackoff {
		return false
	}
	return f.meta.FetchedAt.IsZero() || now.Sub(f.meta.FetchedAt) >= f.interval
}

// refreshDue fetches every feed whose interval elapsed, sequentially so
// peak parse memory stays bounded to one feed at a time.
func (s *feedStore) refreshDue(ctx context.Context) {
	for _, f := range s.feeds {
		if ctx.Err() != nil {
			return
		}
		if !s.due(f, s.now()) {
			continue
		}
		err := s.fetch(ctx, f)
		f.mu.Lock()
		f.lastTry = s.now()
		if err != nil {
			f.lastErr = redact(err.Error(), s.authKeys)
		} else {
			f.lastErr = ""
		}
		f.mu.Unlock()
		if err != nil {
			s.log.Warn("reputation feed refresh failed (keeping last good)", "feed", f.spec.Name, "err", redact(err.Error(), s.authKeys))
		}
	}
}

func (s *feedStore) fetch(ctx context.Context, f *feed) error {
	if f.url == "" {
		return fmt.Errorf("no url configured")
	}
	maxBytes := f.spec.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxBytes
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "xhelix-domainrep/1")
	if k := s.authKeys[f.spec.KeyGated]; k != "" {
		req.Header.Set("Auth-Key", k)
	} else if strings.Contains(f.url, "abuse.ch") && s.authKeys["abusech"] != "" {
		req.Header.Set("Auth-Key", s.authKeys["abusech"])
	}
	f.mu.Lock()
	m := f.meta
	f.mu.Unlock()
	if f.data.Load() != nil {
		if m.ETag != "" {
			req.Header.Set("If-None-Match", m.ETag)
		}
		if m.LastModified != "" {
			req.Header.Set("If-Modified-Since", m.LastModified)
		}
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified && f.data.Load() != nil {
		m.FetchedAt = s.now()
		s.saveMeta(f, m)
		return nil
	}
	if resp.StatusCode/100 != 2 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, f.spec.Name+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	n, err := io.Copy(tmp, io.LimitReader(resp.Body, maxBytes+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if n > maxBytes {
		return fmt.Errorf("feed larger than %d bytes", maxBytes)
	}
	fd, err := parseFeedFile(tmpName, f.spec, s.opts)
	if err != nil {
		return err
	}
	if err := os.Rename(tmpName, s.cachePath(f)); err != nil {
		return err
	}
	m = feedMeta{FetchedAt: s.now(), ETag: resp.Header.Get("ETag"), LastModified: resp.Header.Get("Last-Modified"), Bytes: n, Entries: fd.entries}
	f.data.Store(fd) // atomic swap; readers never see a partial set
	s.saveMeta(f, m)
	s.log.Info("reputation feed refreshed", "feed", f.spec.Name, "entries", fd.entries, "bytes", n)
	return nil
}

func (s *feedStore) saveMeta(f *feed, m feedMeta) {
	f.mu.Lock()
	f.meta = m
	f.mu.Unlock()
	b, _ := json.Marshal(m)
	tmp := s.metaPath(f) + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, s.metaPath(f))
	}
}

func (s *feedStore) status() []FeedStatus {
	now := s.now()
	out := make([]FeedStatus, 0, len(s.feeds))
	for _, f := range s.feeds {
		f.mu.Lock()
		st := FeedStatus{
			Name: f.spec.Name, Category: f.spec.Category, Licence: f.spec.Licence, Note: f.spec.Note,
			URL: redact(f.url, s.authKeys), Enabled: f.enabled, OffReason: f.offReason,
			Entries: f.meta.Entries, FetchedAt: f.meta.FetchedAt, LastAttempt: f.lastTry, LastError: f.lastErr,
		}
		f.mu.Unlock()
		st.Loaded = f.data.Load() != nil
		if st.Enabled {
			if st.FetchedAt.IsZero() {
				st.Stale = true
			} else {
				st.AgeSeconds = int64(now.Sub(st.FetchedAt) / time.Second)
				st.Stale = now.Sub(st.FetchedAt) > 3*f.interval
			}
		}
		out = append(out, st)
	}
	return out
}

// credentialHeaders are the request headers that carry feed credentials.
// net/http already drops Authorization/Cookie on cross-host redirects but
// copies custom headers such as abuse.ch's Auth-Key verbatim.
var credentialHeaders = []string{"Auth-Key"}

// withCredentialRedirectPolicy returns a shallow copy of c whose redirect
// policy strips credentialHeaders when a redirect leaves the original
// request's host (host:port, case-insensitive) or downgrades https to http.
// net/http re-copies the original headers on every hop, so a redirect back
// to the original host gets them again. The caller's CheckRedirect (or the
// default 10-hop limit) still applies.
func withCredentialRedirectPolicy(c *http.Client) *http.Client {
	cp := *c
	prev := c.CheckRedirect
	cp.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > 0 {
			orig := via[0].URL
			if !strings.EqualFold(req.URL.Host, orig.Host) || (orig.Scheme == "https" && req.URL.Scheme != "https") {
				for _, h := range credentialHeaders {
					req.Header.Del(h)
				}
			}
		}
		if prev != nil {
			return prev(req, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return &cp
}

func redact(s string, keys map[string]string) string {
	for _, k := range keys {
		if k != "" {
			s = strings.ReplaceAll(s, k, "REDACTED")
		}
	}
	return s
}
