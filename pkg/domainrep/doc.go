// Package domainrep is xhelix's domain/IP reputation engine (Phase L2,
// docs/LEARNING_AND_CAUSAL_ENGINE_REVIEW_2026-11-29.md §9.2).
//
// It combines three independent evidence sources into a Verdict:
//
//  1. Offline feeds (feeds.go Catalog): Spamhaus DROP/ASN-DROP, abuse.ch
//     Feodo + SSLBL, Phishing.Database, Tor exits, FireHOL level1, hagezi
//     TIF / NRD / DGA, optional Tranco/Umbrella rank, key-gated URLhaus /
//     ThreatFox. Feeds are cached on disk, refreshed on an interval,
//     size-bounded, swapped atomically, and the last good copy is kept
//     when a fetch fails. Domain sets are stored as sorted 64-bit hashes.
//  2. Filtering-resolver oracles (oracle.go): Quad9 (9.9.9.9 vs 9.9.9.10),
//     Cloudflare (1.1.1.2 vs 1.1.1.1), NextDNS (profile vs an unfiltered
//     resolver), Spamhaus DBL via DQS. A name counts as blocked ONLY when
//     the filtered and unfiltered answers differ AND the vendor's block
//     signature is present (Quad9: NXDOMAIN without SOA / EDE 17;
//     Cloudflare: 0.0.0.0 / EDE 16). Every oracle must pass a self-test
//     against the vendor's test domain before it is used, and is disabled
//     again when a later self-test fails. Results are cached 24h and all
//     queries are rate-limited globally and per oracle. Two agreeing
//     oracles are strong evidence; one is moderate.
//  3. A lexical DGA scorer (dga.go) on the registrable label only. It is
//     never a verdict on its own: it raises strength only together with
//     NRD membership or absence from a loaded popularity rank.
//
// Lookup is offline and non-blocking (feeds, DGA, cached oracle results)
// and is safe on the event hot path. EnrichEvent stamps rule-visible tags
// (bad_ip_match, tor_node, domain_rep_*) for ruleset/core/net.yaml.
//
// # Privacy
//
// Oracle queries disclose every queried domain name, together with this
// server's public IP, to the oracle vendors (Quad9, Cloudflare, NextDNS,
// Spamhaus). To limit that:
//
//   - The async path only queries names passed to ObserveResolved. Callers
//     must pass only names the host itself resolved (DNS query or answer
//     telemetry such as dns_qname / dns_name), never SNI, HTTP Host headers
//     or other attacker-chosen strings. EnrichEvent follows this rule.
//   - Local zones (.local, .internal, .lan, reverse zones …), CDN/cloud
//     infrastructure suffixes and popular (ranked) names are never sent.
//   - DoH clients dial the vendor IP directly and ignore proxy env vars.
//   - Check(useOracles=true) is for explicit operator lookups
//     (xhelixctl reputation check). That also discloses the name.
//
// No vendor has granted an explicit licence for automated lookups from a
// product. ToS confirmation from Quad9 and Cloudflare is pending; the
// owner decided to default oracles on regardless (decision 9). Each oracle
// can be disabled in config. The NextDNS free tier has a query cap.
package domainrep
