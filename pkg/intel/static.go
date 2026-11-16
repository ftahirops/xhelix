package intel

import (
	"bytes"
	"fmt"
	"gopkg.in/yaml.v3"
	"io"
	"net"
	"os"
	"time"
)

type StaticIndicators struct {
	IPs           []string  `yaml:"ips"`
	SHA256        []string  `yaml:"sha256,omitempty"`
	ReviewedAt    time.Time `yaml:"reviewed_at,omitempty"`
	ExpiresAt     time.Time `yaml:"expires_at,omitempty"`
	Revision      uint64    `yaml:"revision,omitempty"`
	Present       bool      `yaml:"-"`
	PolicyVersion int       `yaml:"-"`
	seal          string
}
type staticFile struct {
	Version          int    `yaml:"version"`
	Description      string `yaml:"description"`
	StaticIndicators `yaml:",inline"`
}

// LoadStaticIndicators reads an explicit protected operator denylist. These are
// known-malicious assertions, never attacker-extracted candidate strings. No
// match does not establish benignity or remote-feed freshness/completeness.
// A missing file is an absent source, not an authenticated empty catalog.
func LoadStaticIndicators(path string) (StaticIndicators, error) {
	data, err := readStaticPolicy(path)
	if os.IsNotExist(err) {
		return StaticIndicators{}, nil
	}
	if err != nil {
		return StaticIndicators{}, err
	}
	var f staticFile
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err = decoder.Decode(&f); err != nil {
		return StaticIndicators{}, fmt.Errorf("invalid IOC policy")
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return StaticIndicators{}, fmt.Errorf("trailing IOC policy document")
	}
	if (f.Version != 1 && f.Version != 2) || len(f.Description) > 4096 || len(f.IPs)+len(f.SHA256) > maxStaticSHA256 {
		return StaticIndicators{}, fmt.Errorf("unsupported or oversized IOC policy")
	}
	if f.Version == 1 && (!f.ReviewedAt.IsZero() || !f.ExpiresAt.IsZero() || f.Revision != 0) {
		return StaticIndicators{}, fmt.Errorf("validity metadata requires IOC policy version 2")
	}
	if f.Version == 2 && (f.ReviewedAt.IsZero() || !f.ExpiresAt.After(f.ReviewedAt) || f.ExpiresAt.Sub(f.ReviewedAt) > 30*24*time.Hour || f.Revision == 0) {
		return StaticIndicators{}, fmt.Errorf("version-2 IOC policy requires bounded validity and revision")
	}
	for _, ip := range f.IPs {
		if net.ParseIP(ip) == nil {
			return StaticIndicators{}, fmt.Errorf("invalid literal IP indicator")
		}
	}
	for i, h := range f.SHA256 {
		value, ok := canonicalSHA256(h)
		if !ok {
			return StaticIndicators{}, fmt.Errorf("invalid SHA-256 indicator")
		}
		f.SHA256[i] = value
	}
	f.Present = true
	f.PolicyVersion = f.Version
	f.seal = sourceHash(f.StaticIndicators)
	return f.StaticIndicators, nil
}

// LoadStaticFile preserves the legacy IP-only caller interface.
func LoadStaticFile(path string) ([]string, error) {
	v, err := LoadStaticIndicators(path)
	return v.IPs, err
}
