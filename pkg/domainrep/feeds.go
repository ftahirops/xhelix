package domainrep

import (
	"archive/zip"
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// Feed categories. The category decides what a hit means; see
// Verdict.Strength.
const (
	CatThreat   = "threat"    // curated malicious infra (strong)
	CatPhishing = "phishing"  // active phishing hosts (strong)
	CatTor      = "tor"       // Tor exit relays (policy signal, not malice)
	CatNRD      = "nrd"       // newly registered domains (weak alone)
	CatDGA      = "dga"       // NRD filtered to high-entropy names (moderate)
	CatRank     = "rank"      // popularity damper (Tranco/Umbrella)
	CatJA3      = "ja3"       // malicious TLS client fingerprints
	CatCertSHA1 = "cert_sha1" // malicious TLS server certificates
	CatASN      = "asn"       // hijacked / malicious ASNs
)

type feedFormat int

const (
	fmtIPList       feedFormat = iota // IP or CIDR per line; '#' / ';' comments
	fmtSpamhausJSON                   // NDJSON {"cidr": ...}
	fmtSpamhausASN                    // NDJSON {"asn": ...}
	fmtDomainList                     // domain per line; hosts / adblock syntax tolerated; IP lines -> ip set
	fmtCSVColumn                      // '#'-commented CSV; Column picks the indicator
	fmtRankZip                        // zip with "rank,domain" CSV (Tranco / Umbrella)
)

// FeedSpec describes one feed in the catalog.
type FeedSpec struct {
	Name     string
	URL      string // may contain {auth_key}
	Category string
	Licence  string
	Note     string
	// DefaultOn feeds are enabled unless listed in disabled_feeds.
	DefaultOn bool
	// KeyGated feeds stay off until the operator supplies the named
	// key ("abusech"), regardless of DefaultOn / enabled_feeds.
	KeyGated string
	// Wildcard lists match the entry and all of its subdomains.
	Wildcard    bool
	Format      feedFormat
	Column      int
	MinInterval time.Duration
	MaxBytes    int64
	AllowEmpty  bool
}

const (
	defaultMaxBytes = 32 << 20
	bigMaxBytes     = 96 << 20
	maxFeedEntries  = 8_000_000
)

// Catalog returns the built-in feed list. Default-on feeds are the
// licence-clean set from docs/LEARNING_AND_CAUSAL_ENGINE_REVIEW §9.2 L2.
func Catalog() []FeedSpec {
	return []FeedSpec{
		{Name: "spamhaus_drop_v4", URL: "https://www.spamhaus.org/drop/drop_v4.json", Category: CatThreat, Format: fmtSpamhausJSON, DefaultOn: true, MinInterval: time.Hour,
			Licence: "Spamhaus DROP terms (free; https://www.spamhaus.org/drop/terms/)"},
		{Name: "spamhaus_drop_v6", URL: "https://www.spamhaus.org/drop/drop_v6.json", Category: CatThreat, Format: fmtSpamhausJSON, DefaultOn: true, MinInterval: time.Hour,
			Licence: "Spamhaus DROP terms (free; https://www.spamhaus.org/drop/terms/)"},
		{Name: "spamhaus_asndrop", URL: "https://www.spamhaus.org/drop/asndrop.json", Category: CatASN, Format: fmtSpamhausASN, DefaultOn: true, MinInterval: time.Hour,
			Licence: "Spamhaus DROP terms (free; https://www.spamhaus.org/drop/terms/)", Note: "matches only when the caller supplies the destination ASN"},
		{Name: "abusech_feodo", URL: "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt", Category: CatThreat, Format: fmtIPList, DefaultOn: true, AllowEmpty: true, MinInterval: 5 * time.Minute,
			Licence: "CC0 (abuse.ch)"},
		{Name: "abusech_sslbl_ip", URL: "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv", Category: CatThreat, Format: fmtCSVColumn, Column: 1, AllowEmpty: true, MinInterval: 5 * time.Minute,
			Licence: "CC0 (abuse.ch)", Note: "deprecated by abuse.ch on 2025-01-03 (empty); off by default"},
		{Name: "abusech_sslbl_ja3", URL: "https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv", Category: CatJA3, Format: fmtCSVColumn, Column: 0, DefaultOn: true, MinInterval: time.Hour,
			Licence: "CC0 (abuse.ch)", Note: "list not updated since 2021-08"},
		{Name: "abusech_sslbl_cert", URL: "https://sslbl.abuse.ch/blacklist/sslblacklist.csv", Category: CatCertSHA1, Format: fmtCSVColumn, Column: 1, DefaultOn: true, MinInterval: 5 * time.Minute,
			Licence: "CC0 (abuse.ch)"},
		{Name: "phishing_database", URL: "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt", Category: CatPhishing, Format: fmtDomainList, DefaultOn: true, MinInterval: time.Hour,
			Licence: "MIT (Phishing.Database)"},
		{Name: "tor_exits", URL: "https://check.torproject.org/torbulkexitlist", Category: CatTor, Format: fmtIPList, DefaultOn: true, MinInterval: 30 * time.Minute,
			Licence: "Tor Project public data (no explicit licence stated)"},
		{Name: "firehol_level1", URL: "https://iplists.firehol.org/files/firehol_level1.netset", Category: CatThreat, Format: fmtIPList, DefaultOn: true, MinInterval: time.Hour,
			Licence: "aggregate of upstream lists, each under its own terms", Note: "contains bogons (10/8, 192.168/16 …); non-public addresses are never matched"},
		{Name: "hagezi_tif", URL: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt", Category: CatThreat, Format: fmtDomainList, Wildcard: true, DefaultOn: true, MinInterval: time.Hour,
			Licence: "GPL-3.0 (data, loaded not linked)"},
		{Name: "hagezi_nrd7", URL: "https://cdn.jsdelivr.net/gh/hagezi/nrd@latest/domains/nrd7.txt", Category: CatNRD, Format: fmtDomainList, Wildcard: true, DefaultOn: true, MaxBytes: bigMaxBytes, MinInterval: 4 * time.Hour,
			Licence: "GPL-3.0 (data, loaded not linked)", Note: "~2.3M names, ~18 MiB resident"},
		{Name: "hagezi_nrd14_8", URL: "https://cdn.jsdelivr.net/gh/hagezi/nrd@latest/domains/nrd14-8.txt", Category: CatNRD, Format: fmtDomainList, Wildcard: true, MaxBytes: bigMaxBytes, MinInterval: 4 * time.Hour,
			Licence: "GPL-3.0 (data, loaded not linked)", Note: "days 8-14; ~3M names; off by default for memory"},
		{Name: "hagezi_dga7", URL: "https://cdn.jsdelivr.net/gh/hagezi/nrd@latest/domains/dga7.txt", Category: CatDGA, Format: fmtDomainList, Wildcard: true, DefaultOn: true, MinInterval: 4 * time.Hour,
			Licence: "GPL-3.0 (data, loaded not linked)"},
		{Name: "hagezi_dga14", URL: "https://cdn.jsdelivr.net/gh/hagezi/nrd@latest/domains/dga14.txt", Category: CatDGA, Format: fmtDomainList, Wildcard: true, MaxBytes: bigMaxBytes, MinInterval: 4 * time.Hour,
			Licence: "GPL-3.0 (data, loaded not linked)", Note: "superset of dga7; off by default"},
		{Name: "rank_top", URL: "", Category: CatRank, Format: fmtRankZip, MinInterval: 24 * time.Hour,
			Licence: "UNCLEAR (Tranco / Umbrella terms not reviewed); off unless rank_list_url is set"},
		{Name: "urlhaus_hostfile", URL: "https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/hostfile.txt", Category: CatThreat, Format: fmtDomainList, KeyGated: "abusech", MinInterval: 5 * time.Minute,
			Licence: "abuse.ch (Auth-Key required since 2026-10-21; free tier non-commercial)", Note: "export URL path UNVERIFIED (docs behind login); override via feed_urls"},
		{Name: "threatfox_hostfile", URL: "https://threatfox-api.abuse.ch/v2/files/exports/{auth_key}/hostfile.txt", Category: CatThreat, Format: fmtDomainList, KeyGated: "abusech", MinInterval: 5 * time.Minute,
			Licence: "abuse.ch (Auth-Key required since 2026-10-21; free tier non-commercial)", Note: "export URL path UNVERIFIED (docs behind login); override via feed_urls"},
	}
}

// feedData is the parsed, immutable content of one feed.
type feedData struct {
	domains *domainSet
	ips     *ipSet
	tokens  tokenSet
	entries int
}

var errEmptyFeed = errors.New("feed parsed to zero entries")

type parseOpts struct {
	rankTopN int
}

// parseFeedFile parses a cached feed file.
func parseFeedFile(path string, spec FeedSpec, o parseOpts) (*feedData, error) {
	if spec.Format == fmtRankZip {
		return parseRankZip(path, o.rankTopN)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseFeed(f, spec)
}

func parseFeed(r io.Reader, spec FeedSpec) (*feedData, error) {
	var (
		hashes []uint64
		ranges []ipRange
		tokens = tokenSet{}
	)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	n := 0
	add := func() error {
		n++
		if n > maxFeedEntries {
			return fmt.Errorf("feed exceeds %d entries", maxFeedEntries)
		}
		return nil
	}
	addIP := func(s string) bool {
		if p, err := netip.ParsePrefix(s); err == nil {
			ranges = append(ranges, prefixRange(p))
			return true
		}
		if a, err := netip.ParseAddr(s); err == nil {
			ranges = append(ranges, prefixRange(netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())))
			return true
		}
		return false
	}
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' || line[0] == '!' {
			continue
		}
		switch spec.Format {
		case fmtIPList:
			if i := strings.IndexAny(line, ";# \t"); i > 0 {
				line = line[:i]
			}
			if addIP(line) {
				if err := add(); err != nil {
					return nil, err
				}
			}
		case fmtSpamhausJSON:
			var rec struct {
				CIDR string `json:"cidr"`
			}
			if json.Unmarshal([]byte(line), &rec) == nil && rec.CIDR != "" && addIP(rec.CIDR) {
				if err := add(); err != nil {
					return nil, err
				}
			}
		case fmtSpamhausASN:
			var rec struct {
				ASN uint32 `json:"asn"`
			}
			if json.Unmarshal([]byte(line), &rec) == nil && rec.ASN != 0 {
				tokens[strconv.FormatUint(uint64(rec.ASN), 10)] = struct{}{}
				if err := add(); err != nil {
					return nil, err
				}
			}
		case fmtCSVColumn:
			cols := strings.Split(line, ",")
			if spec.Column >= len(cols) {
				continue
			}
			v := strings.ToLower(strings.Trim(strings.TrimSpace(cols[spec.Column]), `"`))
			if v == "" {
				continue
			}
			if spec.Category == CatThreat {
				if !addIP(v) {
					continue
				}
			} else {
				if !isHex(v) {
					continue
				}
				tokens[v] = struct{}{}
			}
			if err := add(); err != nil {
				return nil, err
			}
		case fmtDomainList:
			host := domainFromLine(line)
			if host == "" {
				continue
			}
			if addIP(host) {
				if err := add(); err != nil {
					return nil, err
				}
				continue
			}
			d := NormalizeDomain(strings.TrimPrefix(host, "*."))
			if d == "" {
				continue
			}
			hashes = append(hashes, hashName(d))
			if err := add(); err != nil {
				return nil, err
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	fd := &feedData{domains: newDomainSet(hashes), ips: newIPSet(ranges), entries: n}
	if len(tokens) > 0 {
		fd.tokens = tokens
	}
	if n == 0 && !spec.AllowEmpty {
		return nil, errEmptyFeed
	}
	return fd, nil
}

// domainFromLine extracts the host from plain, hosts-file
// ("0.0.0.0 evil.example") and adblock ("||evil.example^") syntax.
func domainFromLine(line string) string {
	if i := strings.IndexByte(line, '#'); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	if strings.HasPrefix(line, "||") {
		line = strings.TrimPrefix(line, "||")
		if i := strings.IndexAny(line, "^$/"); i >= 0 {
			line = line[:i]
		}
		return line
	}
	f := strings.Fields(line)
	switch len(f) {
	case 0:
		return ""
	case 1:
		return f[0]
	default:
		switch f[0] {
		case "0.0.0.0", "127.0.0.1", "::", "::1":
			return f[1]
		}
		return f[0]
	}
}

func isHex(s string) bool {
	if len(s) < 8 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// parseRankZip loads the first topN eTLD+1s of a Tranco/Umbrella
// "rank,domain" CSV inside a zip archive. Only registrable domains are
// kept, so "popular" means the registrable domain is popular.
func parseRankZip(path string, topN int) (*feedData, error) {
	if topN <= 0 {
		topN = 100_000
	}
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	if len(zr.File) == 0 {
		return nil, errEmptyFeed
	}
	rc, err := zr.File[0].Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	sc := bufio.NewScanner(io.LimitReader(rc, bigMaxBytes))
	var hashes []uint64
	for sc.Scan() && len(hashes) < topN {
		line := sc.Text()
		i := strings.IndexByte(line, ',')
		if i < 0 {
			continue
		}
		d := NormalizeDomain(line[i+1:])
		if d == "" {
			continue
		}
		if e, _ := Registrable(d); e != "" {
			d = e
		}
		hashes = append(hashes, hashName(d))
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(hashes) == 0 {
		return nil, errEmptyFeed
	}
	return &feedData{domains: newDomainSet(hashes), ips: &ipSet{}, entries: len(hashes)}, nil
}
