package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sample = `/x/xhelix: go1.23.4
	path	github.com/xhelix/xhelix/cmd/xhelix
	mod	github.com/xhelix/xhelix	(devel)
	dep	github.com/cilium/ebpf	v0.16.0	h1:abc=
	dep	gopkg.in/yaml.v3	v3.0.1	h1:def=
	dep	example.com/old	v1.0.0	h1:ghi=
	=>	example.com/new	v1.2.0	h1:jkl=
	build	-buildmode=exe
`

func TestParseVersionM(t *testing.T) {
	mainPath, deps, gv := parseVersionM(sample)
	if mainPath != "github.com/xhelix/xhelix/cmd/xhelix" || gv != "go1.23.4" {
		t.Fatalf("main=%q go=%q", mainPath, gv)
	}
	if deps["github.com/cilium/ebpf"] != "v0.16.0" || deps["gopkg.in/yaml.v3"] != "v3.0.1" {
		t.Fatalf("deps=%v", deps)
	}
	if deps["example.com/old"] != "v1.2.0" {
		t.Fatalf("replacement not applied: %v", deps)
	}
}

func TestBuild(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "xhelix")
	if err := os.WriteFile(bin, []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	b, err := build("1.2.3", "abc", []string{bin}, func(string) (string, error) { return sample, nil })
	if err != nil {
		t.Fatal(err)
	}
	if b.BOMFormat != "CycloneDX" || len(b.Components) != 4 { // 1 binary + 3 libs
		t.Fatalf("components=%d", len(b.Components))
	}
	if b.Components[0].Hashes[0].Content == "" {
		t.Fatal("binary hash missing")
	}
	var purls []string
	for _, c := range b.Components {
		purls = append(purls, c.PURL)
	}
	if !strings.Contains(strings.Join(purls, " "), "pkg:golang/gopkg.in/yaml.v3@v3.0.1") {
		t.Fatalf("purl missing: %v", purls)
	}
}

func TestBuildRejectsNonGoBinary(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "x")
	_ = os.WriteFile(bin, []byte("x"), 0o755)
	if _, err := build("", "", []string{bin}, func(string) (string, error) { return "garbage", nil }); err == nil {
		t.Fatal("expected error")
	}
}
