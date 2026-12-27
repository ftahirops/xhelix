package shadowgate

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/xhelix/xhelix/pkg/cagedns"
)

// Persistence of NameHistory (so a daemon restart does not erase what a name
// resolved to a minute before it). The file is bounded by construction: at
// most maxNameKeys names x maxNameSnapshots answers, and Load refuses a file
// larger than maxNameFileBytes.
//
// Trust: the file lives in the daemon state directory (root, 0600) next to the
// shadow store. It is NOT signed, so Load never takes it at its word: every
// snapshot is re-run through the pkg/cagedns filter (a restricted address with
// no recorded signed static entry behind it is dropped), future-dated
// snapshots are dropped, and the evaluator still only consults names the signed
// policy lists and re-checks restricted addresses against that policy. A damaged
// file is an error and the history stays EMPTY, so named traffic is judged
// WouldBlock (the gate cannot pass on it): fail closed.
const (
	maxNameFileBytes = 8 << 20
	nameFileVersion  = 1
	// loadSkew is how far ahead of now a snapshot may claim to start.
	loadSkew = time.Minute
)

type nameFile struct {
	V     int          `json:"v"`
	Names []nameFileEn `json:"names"`
}

type nameFileEn struct {
	Host  string        `json:"host"`
	Port  uint16        `json:"port"`
	Proto string        `json:"proto"`
	Snaps []nameFileSnp `json:"snaps"`
}

type nameFileSnp struct {
	At      time.Time `json:"at"`
	Expires time.Time `json:"expires"`
	Addrs   []string  `json:"addrs"`
	Static  []string  `json:"static,omitempty"`
}

func strs(as []netip.Addr) []string {
	out := make([]string, 0, len(as))
	for _, a := range as {
		out = append(out, a.String())
	}
	return out
}

func (h *NameHistory) logger() *slog.Logger {
	if h.Log != nil {
		return h.Log
	}
	return slog.Default()
}

// persist rewrites the file (atomic rename). A failure is logged and does not
// fail the record: the in-memory history stays correct, only restart survival
// is lost (and then the restart fails closed, see above).
func (h *NameHistory) persist() {
	if h.Path == "" {
		return
	}
	h.mu.Lock()
	doc := nameFile{V: nameFileVersion}
	keys := make([]nameKey, 0, len(h.snaps))
	for k := range h.snaps {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.host != b.host {
			return a.host < b.host
		}
		if a.port != b.port {
			return a.port < b.port
		}
		return a.proto < b.proto
	})
	for _, k := range keys {
		en := nameFileEn{Host: k.host, Port: k.port, Proto: k.proto}
		for _, sn := range h.snaps[k] {
			en.Snaps = append(en.Snaps, nameFileSnp{At: sn.at, Expires: sn.expires, Addrs: strs(sn.addrs), Static: strs(sn.static)})
		}
		doc.Names = append(doc.Names, en)
	}
	h.mu.Unlock()
	b, err := json.Marshal(doc)
	if err == nil {
		err = writeFileAtomic(h.Path, b)
	}
	if err != nil {
		h.logger().Warn("shadow name history not persisted: a restart will start with an empty history (named traffic is then judged would-block)", "path", h.Path, "err", err)
	}
}

func writeFileAtomic(path string, b []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".names-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, werr := tmp.Write(b)
	cerr := tmp.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(name)
		if werr != nil {
			return werr
		}
		return cerr
	}
	if err := os.Chmod(name, 0o600); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}

func parseAddrs(ss []string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, s := range ss {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

// Load reads Path. A missing file is not an error (first start). now bounds
// future-dated snapshots. On any error the history is left empty.
func (h *NameHistory) Load(now time.Time) error {
	if h.Path == "" {
		return nil
	}
	f, err := os.Open(h.Path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxNameFileBytes+1))
	if err != nil {
		return err
	}
	if len(b) > maxNameFileBytes {
		return fmt.Errorf("name history %s larger than %d bytes", h.Path, maxNameFileBytes)
	}
	var doc nameFile
	if err := json.Unmarshal(b, &doc); err != nil {
		return fmt.Errorf("name history %s: %w", h.Path, err)
	}
	if doc.V != nameFileVersion {
		return fmt.Errorf("name history %s: unsupported version %d", h.Path, doc.V)
	}
	if len(doc.Names) > maxNameKeys {
		return fmt.Errorf("name history %s: more than %d names", h.Path, maxNameKeys)
	}
	snaps := map[nameKey][]nameSnap{}
	for _, en := range doc.Names {
		if cagedns.ValidateHost(en.Host) != nil || en.Port == 0 || (en.Proto != "tcp" && en.Proto != "udp") || len(en.Snaps) > maxNameSnapshots {
			return fmt.Errorf("name history %s: bad entry %q", h.Path, en.Host)
		}
		var out []nameSnap
		for _, sp := range en.Snaps {
			if sp.At.After(now.Add(loadSkew)) || (len(out) > 0 && sp.At.Before(out[len(out)-1].at)) {
				continue
			}
			ad, e1 := parseAddrs(sp.Addrs)
			st, e2 := parseAddrs(sp.Static)
			if e1 != nil || e2 != nil {
				return fmt.Errorf("name history %s: unparsable address in %q", h.Path, en.Host)
			}
			if len(ad) > 0 {
				ex := cagedns.Explicit{}
				for _, a := range st {
					ex[a.Unmap()] = struct{}{}
				}
				ok, err := h.filter()(en.Host, ad, ex)
				if err != nil {
					continue // an answer the enforcer's filter refuses is not history
				}
				ad = ok
			}
			out = append(out, nameSnap{at: sp.At, expires: sp.Expires, addrs: ad, static: st})
		}
		if len(out) > 0 {
			snaps[nameKey{en.Host, en.Port, en.Proto}] = out
		}
	}
	h.mu.Lock()
	h.snaps = snaps
	h.mu.Unlock()
	return nil
}

func (h *NameHistory) filter() func(host string, raw []netip.Addr, explicit cagedns.Explicit) ([]netip.Addr, error) {
	if h.Filter != nil {
		return h.Filter
	}
	return cagedns.NewResolver(cagedns.ResolverOptions{}).Filter
}
