package review

import (
	"fmt"
	"net"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/xhelix/xhelix/pkg/tier"
)

// OwnerSpec is an item the owner adds to a review themself (egress
// destination, exec binary, listen port or file path class). It carries no
// learned evidence; the daemon tiers it with the same rubric
// (baseline.ProfileDossier.EvaluateOwnerItem -> pkg/tier Evaluate) every
// time the review is read, so a later feed or rubric change re-tiers it.
type OwnerSpec struct {
	Kind    string    `json:"kind"`             // egress | exec | listen | file
	Host    string    `json:"host,omitempty"`   // egress: IP or domain
	Port    uint16    `json:"port,omitempty"`   // egress / listen
	Proto   string    `json:"proto,omitempty"`  // egress / listen: tcp | udp
	Path    string    `json:"path,omitempty"`   // exec
	SHA256  string    `json:"sha256,omitempty"` // exec
	Op      string    `json:"op,omitempty"`     // file: read | write
	Class   string    `json:"class,omitempty"`  // file path class
	Reason  string    `json:"reason"`
	AddedAt time.Time `json:"added_at"`
	AddedBy string    `json:"added_by"`
}

var (
	classPattern = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	shaPattern   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	labelPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	tldPattern   = regexp.MustCompile(`^([a-z]{2,63}|xn--[a-z0-9-]{1,59})$`)
)

func validHost(h string) (string, bool) {
	if ip := net.ParseIP(h); ip != nil {
		return ip.String(), true
	}
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if h == "" || len(h) > 253 || !strings.Contains(h, ".") {
		return "", false
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if !labelPattern.MatchString(l) {
			return "", false
		}
	}
	// A name must end in an alphabetic TLD: "127.1", "0x7f.1" or "10.1" are
	// numeric/abbreviated IPv4 spellings that a resolver or connect() may
	// read as an address, not names.
	if !tldPattern.MatchString(labels[len(labels)-1]) {
		return "", false
	}
	return h, true
}

// Normalize validates the spec and returns the canonical copy.
func (o OwnerSpec) Normalize() (OwnerSpec, error) {
	switch o.Kind {
	case "egress":
		h, ok := validHost(strings.TrimSpace(o.Host))
		if !ok {
			return o, fmt.Errorf("egress host must be an IP address or a plain lower-case domain name")
		}
		o.Host = h
		if o.Port == 0 {
			return o, fmt.Errorf("egress port must be 1-65535")
		}
		if o.Proto != "tcp" && o.Proto != "udp" {
			return o, fmt.Errorf("egress proto must be tcp or udp")
		}
	case "listen":
		if o.Port == 0 {
			return o, fmt.Errorf("listen port must be 1-65535")
		}
		if o.Proto != "tcp" && o.Proto != "udp" {
			return o, fmt.Errorf("listen proto must be tcp or udp")
		}
	case "exec":
		p := o.Path
		if p == "" || len(p) > MaxFieldBytes || !path.IsAbs(p) || path.Clean(p) != p || CleanText(p, 0) != p {
			return o, fmt.Errorf("exec path must be a clean absolute path without control characters (max %d bytes)", MaxFieldBytes)
		}
		if !shaPattern.MatchString(o.SHA256) {
			return o, fmt.Errorf("exec sha256 must be 64 lowercase hex characters")
		}
	case "file":
		if o.Op != "read" && o.Op != "write" {
			return o, fmt.Errorf("file op must be read or write")
		}
		if !classPattern.MatchString(o.Class) {
			return o, fmt.Errorf("file class must match [a-z0-9_]{1,64} (a path CLASS such as webroot or persistence_surface, not a path)")
		}
	default:
		return o, fmt.Errorf("unknown owner item kind %q (egress, exec, listen, file)", o.Kind)
	}
	if err := ValidateRequiredReason(o.Reason); err != nil {
		return o, fmt.Errorf("owner-added items need a written reason: %w", err)
	}
	return o, nil
}

// TierItem returns the item kind, the stable key (same key forms as the L3
// learned items, so P4 can unify them) and the pkg/tier item to evaluate.
func (o OwnerSpec) TierItem() (tier.Kind, string, tier.Item) {
	switch o.Kind {
	case "egress":
		port := strconv.Itoa(int(o.Port))
		if net.ParseIP(o.Host) != nil {
			return tier.KindEgress, "egress:" + o.Host + "|" + port, tier.Item{Kind: tier.KindEgress, Key: "egress:" + o.Host + "|" + port, IP: o.Host, Port: o.Port, Proto: o.Proto}
		}
		key := "egress:name:" + o.Host + "|" + port
		return tier.KindEgress, key, tier.Item{Kind: tier.KindEgress, Key: key, Port: o.Port, Proto: o.Proto, Names: []string{o.Host}}
	case "listen":
		key := "listen:" + o.Proto + ":" + strconv.Itoa(int(o.Port))
		return tier.KindInbound, key, tier.Item{Kind: tier.KindInbound, Key: key, LocalPort: o.Port, Proto: o.Proto}
	case "exec":
		key := "exec:" + o.SHA256 + "|" + o.Path
		return tier.KindExec, key, tier.Item{Kind: tier.KindExec, Key: key, Path: o.Path, SHA256: o.SHA256}
	default: // file
		key := "file_class:" + o.Op + ":" + o.Class
		it := tier.Item{Kind: tier.KindFile, Key: key, Class: o.Class}
		if o.Op == "write" {
			it.Writes = 1
		} else {
			it.Reads = 1
		}
		return tier.KindFile, key, it
	}
}

// BuildItem makes the reviewable Item from a spec and its tier result.
func (o OwnerSpec) BuildItem(res tier.Result) Item {
	kind, key, _ := o.TierItem()
	cp := o
	it := Item{Kind: kind, Key: key, Tier: res.Tier, Rubric: res.Rubric, Reasons: res.Reasons, FirstSeen: o.AddedAt, LastSeen: o.AddedAt, Owner: &cp,
		Evidence: map[string]string{"owner_added": "true", "source": o.Kind}}
	switch o.Kind {
	case "egress":
		it.Evidence["dest"] = o.Host + ":" + strconv.Itoa(int(o.Port))
		it.Evidence["proto"] = o.Proto
	case "listen":
		it.Evidence["dest"] = ":" + strconv.Itoa(int(o.Port))
		it.Evidence["proto"] = o.Proto
	case "file":
		it.Evidence["class"] = o.Class
	}
	it.Finish()
	return it
}
