package domainrep

import (
	"math"
	"strings"

	"golang.org/x/net/idna"
)

// DGAFeatures are the lexical features behind a DGA score. They are
// reported verbatim so a reviewer sees why a name looked random.
//
// IMPORTANT: lexical scoring is evidence, never a verdict. Dictionary
// DGAs (e.g. "applehousetable.com") evade it and short brand names
// ("3m.com", "x.com") trip it. Callers must combine a high score with
// NRD membership or "not in the popularity rank" before raising a tier;
// Verdict.Strength already applies that rule.
type DGAFeatures struct {
	Label          string  `json:"label"`
	Length         int     `json:"length"`
	BigramBits     float64 `json:"bigram_bits"`      // mean -log2 P(next|prev); English ≈ 3, random ≈ 5+
	EntropyNorm    float64 `json:"entropy_norm"`     // Shannon entropy / log2(len)
	DigitRatio     float64 `json:"digit_ratio"`      // digits / len
	HexOnly        bool    `json:"hex_only"`         // ≥8 chars of [0-9a-f] mixing letters and digits
	MaxConsonants  int     `json:"max_consonants"`   // longest consonant run
	CharClassFlips int     `json:"char_class_flips"` // letter<->digit transitions
	IDN            bool    `json:"idn,omitempty"`    // punycode label (not scored lexically)
	Infra          bool    `json:"infra,omitempty"`  // CDN/cloud infra suffix (not scored)
}

// infraSuffixes host machine-generated but benign names (per-customer
// hashes, bucket names). Scoring them would flood with false positives.
var infraSuffixes = []string{
	"cloudfront.net", "amazonaws.com", "amazonaws.com.cn", "awsglobalaccelerator.com", "elb.amazonaws.com",
	"akamaiedge.net", "akamai.net", "akamaihd.net", "akamaitechnologies.com", "edgekey.net", "edgesuite.net", "akadns.net",
	"azureedge.net", "azurefd.net", "azurewebsites.net", "cloudapp.net", "cloudapp.azure.com", "windows.net", "trafficmanager.net", "msedge.net",
	"googleusercontent.com", "googlevideo.com", "gvt1.com", "gstatic.com", "1e100.net", "googleapis.com", "appspot.com", "run.app",
	"fastly.net", "fastlylb.net", "cloudflare.net", "cdn77.org", "llnwd.net", "cdngc.net", "b-cdn.net", "edgecastcdn.net",
	"digitaloceanspaces.com", "linodeobjects.com", "hwcdn.net", "kxcdn.com",
}

func isInfra(name string) bool {
	for _, s := range infraSuffixes {
		if hasDomainSuffix(name, s) {
			return true
		}
	}
	return false
}

var bigramLog [27][27]float64

func init() {
	for i := 0; i < 27; i++ {
		var total float64
		for j := 0; j < 27; j++ {
			total += float64(bigramCounts[i][j]) + 1
		}
		for j := 0; j < 27; j++ {
			bigramLog[i][j] = -math.Log2((float64(bigramCounts[i][j]) + 1) / total)
		}
	}
}

func isVowel(c byte) bool { return strings.IndexByte("aeiouy", c) >= 0 }

// DGAScore scores an already-normalised domain on its registrable label
// only (eTLD+1 minus the public suffix). Score is 0..1; ≥0.7 means
// "random-looking". Infra-suffix and IDN names return 0 with the
// feature flag set.
func DGAScore(name string) (float64, DGAFeatures) {
	var f DGAFeatures
	if isInfra(name) {
		f.Infra = true
		return 0, f
	}
	_, label := Registrable(name)
	if label == "" {
		return 0, f
	}
	f.Label = label
	f.Length = len(label)
	if strings.HasPrefix(label, "xn--") {
		f.IDN = true
		if u, err := idna.Lookup.ToUnicode(label); err == nil && u != label {
			// Non-Latin scripts have no English bigram model; we refuse
			// to guess rather than flag every IDN.
			return 0, f
		}
	}

	var digits, flips, run int
	counts := map[byte]int{}
	prevClass := 0
	for i := 0; i < len(label); i++ {
		c := label[i]
		counts[c]++
		class := 0
		switch {
		case c >= '0' && c <= '9':
			digits++
			class = 2
		case c >= 'a' && c <= 'z':
			class = 1
		}
		if class != 0 && prevClass != 0 && class != prevClass {
			flips++
		}
		if class != 0 {
			prevClass = class
		}
		if class == 1 && !isVowel(c) {
			run++
			if run > f.MaxConsonants {
				f.MaxConsonants = run
			}
		} else {
			run = 0
		}
	}
	f.DigitRatio = float64(digits) / float64(len(label))
	f.CharClassFlips = flips
	if len(label) > 1 {
		var h float64
		for _, n := range counts {
			p := float64(n) / float64(len(label))
			h -= p * math.Log2(p)
		}
		f.EntropyNorm = h / math.Log2(float64(len(label)))
	}
	f.HexOnly = len(label) >= 8 && isHex(label) && digits > 0 && digits < len(label)

	// Bigram surprise over letter runs (digits / hyphens split runs).
	var bits float64
	var trans int
	for _, seg := range strings.FieldsFunc(label, func(r rune) bool { return r < 'a' || r > 'z' }) {
		prev := 26
		for i := 0; i < len(seg); i++ {
			c := int(seg[i] - 'a')
			bits += bigramLog[prev][c]
			trans++
			prev = c
		}
		bits += bigramLog[prev][26]
		trans++
	}
	if trans > 0 {
		f.BigramBits = bits / float64(trans)
	}

	// Combine. Weights hand-tuned on the examples in dga_test.go; the
	// test file is the calibration record.
	bigram := clamp01((f.BigramBits - 4.0) / 2.5)
	letters := len(label) - digits
	if letters < 3 && len(label) < 6 {
		// Tiny, letter-poor labels ("qq", "k8s"): the bigram model has
		// nothing to say.
		bigram = 0
	}
	digit := 0.0
	if letters > 0 && digits > 0 {
		digit = clamp01(f.DigitRatio * 2)
	}
	cons := clamp01(float64(f.MaxConsonants-3) / 3)
	mix := clamp01(float64(flips) / 3)
	ent := 0.0
	if len(label) >= 8 {
		ent = clamp01((f.EntropyNorm - 0.85) / 0.15)
	}
	score := 0.55*bigram + 0.15*digit + 0.15*cons + 0.1*mix + 0.05*ent
	if f.HexOnly {
		score = math.Max(score, 0.8)
	}
	// ≥4 letter/digit alternations ("hjk7g6f5d4") are rare in names
	// humans pick.
	if flips >= 4 {
		score = math.Max(score, 0.75)
	}
	// Very short labels carry little evidence.
	if len(label) < 5 {
		score *= 0.5
	}
	return clamp01(score), f
}

func clamp01(x float64) float64 {
	if x < 0 {
		return 0
	}
	if x > 1 {
		return 1
	}
	return x
}
