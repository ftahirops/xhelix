package cagepolicy

import (
	"encoding/json"
	"sort"

	"github.com/xhelix/xhelix/pkg/tier"
)

// DiffEntry is one allow entry in a diff.
type DiffEntry struct {
	Entry string    `json:"entry"` // "egress tcp 10.0.0.5:5432", "exec <sha> /path" ...
	Kind  string    `json:"kind"`
	Tier  tier.Tier `json:"tier"` // highest tier among the entry's basis items
}

// DiffChange is an entry present in both versions whose tier, acceptance
// mode or reasons changed.
type DiffChange struct {
	Entry  string `json:"entry"`
	Kind   string `json:"kind"`
	Before string `json:"before"`
	After  string `json:"after"`
}

// DiffSummary is the compact form a gate report carries.
type DiffSummary struct {
	Added          int `json:"added"`
	Removed        int `json:"removed"`
	Changed        int `json:"changed"`
	AddedWarn      int `json:"added_warn"`
	AddedNeutral   int `json:"added_neutral"`
	NotAllowedNew  int `json:"not_allowed_new"`
	NotAllowedGone int `json:"not_allowed_gone"`
}

// Diff is the difference between two policy versions of one (unit, sha).
type Diff struct {
	From           int          `json:"from_version"`
	To             int          `json:"to_version"`
	Added          []DiffEntry  `json:"added"`
	Removed        []DiffEntry  `json:"removed"`
	Changed        []DiffChange `json:"changed"`
	NotAllowedNew  []string     `json:"not_allowed_new"`
	NotAllowedGone []string     `json:"not_allowed_gone"`
}

// Summary reduces a diff for a gate report.
func (d Diff) Summary() DiffSummary {
	s := DiffSummary{Added: len(d.Added), Removed: len(d.Removed), Changed: len(d.Changed), NotAllowedNew: len(d.NotAllowedNew), NotAllowedGone: len(d.NotAllowedGone)}
	for _, a := range d.Added {
		switch a.Tier {
		case tier.Warn:
			s.AddedWarn++
		case tier.Neutral:
			s.AddedNeutral++
		}
	}
	return s
}

type flat struct {
	kind  string
	tier  tier.Tier
	state string
}

func basisState(bs []Basis) (tier.Tier, string) {
	type row struct {
		ID, Mode, Reason string
		Tier             string
		Reasons          []tier.Reason
		Owner            bool
	}
	var rows []row
	max := tier.Untiered
	for _, b := range bs {
		if b.Tier > max {
			max = b.Tier
		}
		rows = append(rows, row{ID: b.ItemID, Mode: string(b.Mode), Reason: b.Reason, Tier: b.Tier.String(), Reasons: b.TierReasons, Owner: b.OwnerAdded})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	raw, _ := json.Marshal(rows)
	return max, string(raw)
}

func flatten(p Policy) map[string]flat {
	out := map[string]flat{}
	add := func(kind, name string, bs []Basis) {
		t, st := basisState(bs)
		out[kind+" "+name] = flat{kind: kind, tier: t, state: st}
	}
	for _, e := range p.Egress {
		add("egress", e.Proto+" "+e.IP+":"+itoa(e.Port), e.Basis)
	}
	for _, e := range p.EgressNamed {
		add("egress_named", e.Proto+" "+e.Name+":"+itoa(e.Port), e.Basis)
	}
	for _, e := range p.Exec {
		add("exec", e.SHA256+" "+e.Path, e.Basis)
	}
	for _, e := range p.Listen {
		n := e.Proto + " :" + itoa(e.Port)
		if e.PeerClass != "" {
			n += " peer " + e.PeerClass
		}
		add("listen", n, e.Basis)
	}
	for _, e := range p.Files {
		n := e.Op + " "
		if e.Path != "" {
			n += "path " + e.Path
		} else {
			n += "class " + e.Class
		}
		add("file", n, e.Basis)
	}
	for _, e := range p.Records {
		add("record", e.Key, e.Basis)
	}
	return out
}

func itoa(n uint16) string {
	b, _ := json.Marshal(int(n))
	return string(b)
}

// DiffPolicies compares from -> to. Both must be verified policies; a nil
// from (nothing active before) yields everything as added.
func DiffPolicies(from *Policy, to Policy) Diff {
	d := Diff{To: to.PolicyVersion, Added: []DiffEntry{}, Removed: []DiffEntry{}, Changed: []DiffChange{}, NotAllowedNew: []string{}, NotAllowedGone: []string{}}
	a := map[string]flat{}
	denA := map[string]bool{}
	if from != nil {
		d.From = from.PolicyVersion
		a = flatten(*from)
		for _, x := range append(append([]Denied(nil), from.NotAllowed...), from.DeferredNotAllowed...) {
			denA[x.ItemID+" "+x.Marker+" "+x.Key] = true
		}
	}
	b := flatten(to)
	for k, v := range b {
		old, ok := a[k]
		switch {
		case !ok:
			d.Added = append(d.Added, DiffEntry{Entry: k[len(v.kind)+1:], Kind: v.kind, Tier: v.tier})
		case old.state != v.state:
			d.Changed = append(d.Changed, DiffChange{Entry: k[len(v.kind)+1:], Kind: v.kind, Before: old.tier.String() + " " + old.state, After: v.tier.String() + " " + v.state})
		}
	}
	for k, v := range a {
		if _, ok := b[k]; !ok {
			d.Removed = append(d.Removed, DiffEntry{Entry: k[len(v.kind)+1:], Kind: v.kind, Tier: v.tier})
		}
	}
	denB := map[string]bool{}
	for _, x := range append(append([]Denied(nil), to.NotAllowed...), to.DeferredNotAllowed...) {
		k := x.ItemID + " " + x.Marker + " " + x.Key
		denB[k] = true
		if !denA[k] {
			d.NotAllowedNew = append(d.NotAllowedNew, k)
		}
	}
	for k := range denA {
		if !denB[k] {
			d.NotAllowedGone = append(d.NotAllowedGone, k)
		}
	}
	sortEntries := func(e []DiffEntry) {
		sort.Slice(e, func(i, j int) bool {
			if e[i].Kind != e[j].Kind {
				return e[i].Kind < e[j].Kind
			}
			return e[i].Entry < e[j].Entry
		})
	}
	sortEntries(d.Added)
	sortEntries(d.Removed)
	sort.Slice(d.Changed, func(i, j int) bool {
		if d.Changed[i].Kind != d.Changed[j].Kind {
			return d.Changed[i].Kind < d.Changed[j].Kind
		}
		return d.Changed[i].Entry < d.Changed[j].Entry
	})
	sort.Strings(d.NotAllowedNew)
	sort.Strings(d.NotAllowedGone)
	return d
}
