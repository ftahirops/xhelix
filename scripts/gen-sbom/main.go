// Command gen-sbom writes a CycloneDX 1.5 JSON SBOM from the output of
// `go version -m BINARY...` (the module list Go embeds in every binary).
// Plain stdlib; no new dependencies.
//
//	go run ./scripts/gen-sbom -version 0.0.2 -commit abc123 bin1 bin2 > sbom.cdx.json
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

type hash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type component struct {
	Type       string     `json:"type"`
	BOMRef     string     `json:"bom-ref"`
	Name       string     `json:"name"`
	Version    string     `json:"version,omitempty"`
	PURL       string     `json:"purl,omitempty"`
	Hashes     []hash     `json:"hashes,omitempty"`
	Properties []property `json:"properties,omitempty"`
}

type bom struct {
	BOMFormat    string      `json:"bomFormat"`
	SpecVersion  string      `json:"specVersion"`
	Version      int         `json:"version"`
	Metadata     metadata    `json:"metadata"`
	Components   []component `json:"components"`
	Dependencies []dep       `json:"dependencies"`
}

type metadata struct {
	Component component `json:"component"`
}

type dep struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

// parseVersionM parses `go version -m` output for one binary and returns the
// main module path plus its dependencies as path -> version. A dependency with
// a `=>` replacement line is recorded with the replacement's version.
func parseVersionM(out string) (mainPath string, deps map[string]string, goVer string) {
	deps = map[string]string{}
	var last string
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		switch {
		case len(f) == 2 && f[0] != "path" && strings.HasPrefix(f[1], "go1") && !strings.HasPrefix(line, "\t"):
			goVer = f[1] // "<binary>: go1.x.y"
		case f[0] == "path" && len(f) >= 2:
			mainPath = f[1]
		case f[0] == "dep" && len(f) >= 3:
			deps[f[1]] = f[2]
			last = f[1]
		case f[0] == "=>" && len(f) >= 3 && last != "":
			deps[last] = f[2]
		}
	}
	return
}

func goVersionM(bin string) (string, error) {
	out, err := exec.Command("go", "version", "-m", bin).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("go version -m %s: %v: %s", bin, err, out)
	}
	return string(out), nil
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func purl(path, ver string) string { return "pkg:golang/" + path + "@" + ver }

// build assembles the BOM. run returns `go version -m` output for a binary.
func build(version, commit string, bins []string, run func(string) (string, error)) (bom, error) {
	b := bom{BOMFormat: "CycloneDX", SpecVersion: "1.5", Version: 1}
	b.Metadata.Component = component{Type: "application", BOMRef: "xhelix", Name: "xhelix", Version: version,
		Properties: []property{{"commit", commit}}}
	all := map[string]string{}
	var refs []string
	for _, bin := range bins {
		out, err := run(bin)
		if err != nil {
			return b, err
		}
		mainPath, deps, goVer := parseVersionM(out)
		if mainPath == "" {
			return b, fmt.Errorf("%s: no module path in go version -m output (not a Go binary?)", bin)
		}
		sum, err := fileSHA256(bin)
		if err != nil {
			return b, err
		}
		name := filepath.Base(bin)
		props := []property{{"go.main", mainPath}}
		if goVer != "" {
			props = append(props, property{"go.version", goVer})
		}
		b.Components = append(b.Components, component{Type: "application", BOMRef: "bin:" + name, Name: name,
			Version: version, Hashes: []hash{{"SHA-256", sum}}, Properties: props})
		refs = append(refs, "bin:"+name)
		for p, v := range deps {
			all[p] = v
		}
	}
	var paths []string
	for p := range all {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var depRefs []string
	for _, p := range paths {
		ref := purl(p, all[p])
		b.Components = append(b.Components, component{Type: "library", BOMRef: ref, Name: p, Version: all[p], PURL: ref})
		depRefs = append(depRefs, ref)
	}
	b.Dependencies = append(b.Dependencies, dep{Ref: "xhelix", DependsOn: refs})
	for _, r := range refs {
		b.Dependencies = append(b.Dependencies, dep{Ref: r, DependsOn: depRefs})
	}
	return b, nil
}

func main() {
	version := flag.String("version", "", "release version")
	commit := flag.String("commit", "", "git commit")
	flag.Parse()
	if flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: gen-sbom [-version V] [-commit C] BINARY...")
		os.Exit(2)
	}
	b, err := build(*version, *commit, flag.Args(), goVersionM)
	if err != nil {
		fmt.Fprintln(os.Stderr, "gen-sbom:", err)
		os.Exit(1)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(b); err != nil {
		fmt.Fprintln(os.Stderr, "gen-sbom:", err)
		os.Exit(1)
	}
}
