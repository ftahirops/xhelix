package domainrep

import "testing"

// Calibration record for DGAScore. Changing weights must keep these.
func TestDGAScoreExamples(t *testing.T) {
	high := []string{"0x443j.net", "xjw9qkz2v.com", "kqwzrtplm.ru", "a3f9c0d1e7b2.com", "hjk7g6f5d4.top", "rnhfyqvbzx.net", "zxcvbnmqwe.biz"}
	low := []string{"google.com", "cloudflare.com", "wikipedia.org", "facebook.com", "stackoverflow.com", "github.com",
		"microsoft.com", "letsencrypt.org", "ubuntu.com", "debian.org", "3m.com", "1password.com", "qq.com", "k8s.io", "bbc.co.uk",
		"telegram.org", "aliexpress.com", "www.amazon.co.uk"}
	for _, d := range high {
		s, f := DGAScore(NormalizeDomain(d))
		t.Logf("%-22s %.2f %+v", d, s, f)
		if s < DGAHigh {
			t.Errorf("%s: score %.2f < %.2f", d, s, DGAHigh)
		}
	}
	for _, d := range low {
		s, f := DGAScore(NormalizeDomain(d))
		t.Logf("%-22s %.2f %+v", d, s, f)
		if s >= 0.5 {
			t.Errorf("%s: score %.2f >= 0.5", d, s)
		}
	}
	// Infra suffixes are allowlisted (machine-generated but benign).
	if s, f := DGAScore("d1234abcd.cloudfront.net"); s != 0 || !f.Infra {
		t.Errorf("cloudfront: %.2f %+v", s, f)
	}
	// Punycode (münchen.de) is not scored lexically.
	if s, f := DGAScore(NormalizeDomain("münchen.de")); s != 0 || !f.IDN || f.Label != "xn--mnchen-3ya" {
		t.Errorf("punycode: %.2f %+v", s, f)
	}
	// Score uses the registrable label only: random subdomains of a
	// normal domain do not count.
	if s, _ := DGAScore("xjw9qkz2v.example.com"); s >= 0.5 {
		t.Errorf("subdomain leaked into score: %.2f", s)
	}
}
