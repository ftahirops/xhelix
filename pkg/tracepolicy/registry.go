// Package tracepolicy defines a versioned, bounded registry for opt-in trace
// collection. The registry validates requests before a backend can attach them.
package tracepolicy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const SchemaVersion = 1
const MaxHooks = 64
const MaxEventsPerSecond = 10000

type HookType string

const (
	Tracepoint HookType = "tracepoint"
	FEntry     HookType = "fentry"
	FExit      HookType = "fexit"
	KProbe     HookType = "kprobe"
	UProbe     HookType = "uprobe"
	USDT       HookType = "usdt"
)

// Hook describes one registry-approved attachment and bounded payload request.
type Hook struct {
	Name               string   `json:"name" yaml:"name"`
	Type               HookType `json:"type" yaml:"type"`
	Symbol             string   `json:"symbol" yaml:"symbol"`
	Target             string   `json:"target,omitempty" yaml:"target,omitempty"`
	Arguments          []string `json:"arguments,omitempty" yaml:"arguments,omitempty"`
	MaxEventsPerSecond uint32   `json:"max_events_per_second" yaml:"max_events_per_second"`
}

type Policy struct {
	Version int    `json:"version" yaml:"version"`
	Hooks   []Hook `json:"hooks" yaml:"hooks"`
}

// Capability registry is deliberately a finite list. New hooks require a
// code-reviewed registry update with a tested decoder and attachment method.
var approved = map[HookType]map[string]map[string]bool{
	Tracepoint: {"sched/sched_process_exec": {"pid": true, "filename": true}, "sched/sched_process_exit": {"pid": true}, "syscalls/sys_enter_openat": {"pid": true, "path": true, "flags": true}, "syscalls/sys_enter_capset": {"pid": true, "capabilities": true}},
	KProbe:     {"tcp_connect": {"pid": true, "family": true}, "__x64_sys_finit_module": {"pid": true}, "__x64_sys_init_module": {"pid": true}, "__x64_sys_bpf": {"pid": true, "command": true}, "__x64_sys_ptrace": {"pid": true, "request": true}, "do_mount": {"pid": true}},
	FEntry:     {"tcp_connect": {"pid": true, "family": true}, "tcp_sendmsg": {"pid": true, "size": true}},
	FExit:      {"tcp_connect": {"ret": true}, "tcp_sendmsg": {"ret": true}},
	UProbe:     {"SSL_read": {"buffer_length": true}},
	USDT:       {"xhelix:request_start": {"request_id": true}},
}

func (p Policy) Validate(allowedTargets []string) error {
	if p.Version != SchemaVersion {
		return fmt.Errorf("unsupported trace policy version %d", p.Version)
	}
	if len(p.Hooks) == 0 || len(p.Hooks) > MaxHooks {
		return fmt.Errorf("hook count must be 1..%d", MaxHooks)
	}
	seen := map[string]bool{}
	for i, h := range p.Hooks {
		if h.Name == "" || len(h.Name) > 64 || seen[h.Name] {
			return fmt.Errorf("hook[%d]: invalid or duplicate name", i)
		}
		seen[h.Name] = true
		bySymbol, ok := approved[h.Type]
		if !ok {
			return fmt.Errorf("hook %q: unsupported hook type %q", h.Name, h.Type)
		}
		args, ok := bySymbol[h.Symbol]
		if !ok {
			return fmt.Errorf("hook %q: symbol %q is not in the reviewed registry", h.Name, h.Symbol)
		}
		if h.MaxEventsPerSecond == 0 || h.MaxEventsPerSecond > MaxEventsPerSecond {
			return fmt.Errorf("hook %q: event limit must be 1..%d", h.Name, MaxEventsPerSecond)
		}
		if h.Type == UProbe || h.Type == USDT {
			if !filepath.IsAbs(h.Target) || hasParentSegment(h.Target) || !targetAllowed(h.Target, allowedTargets) {
				return fmt.Errorf("hook %q: target is outside the configured allowlist", h.Name)
			}
		} else if h.Target != "" {
			return fmt.Errorf("hook %q: target is only valid for user-space probes", h.Name)
		}
		if len(h.Arguments) > 8 {
			return fmt.Errorf("hook %q: at most 8 decoded arguments are allowed", h.Name)
		}
		used := map[string]bool{}
		for _, arg := range h.Arguments {
			if !args[arg] || used[arg] {
				return fmt.Errorf("hook %q: unsafe or unsupported argument %q", h.Name, arg)
			}
			used[arg] = true
		}
	}
	return nil
}

func targetAllowed(target string, allowed []string) bool {
	targetReal, err := filepath.EvalSymlinks(target)
	if err != nil {
		return false
	}
	info, err := os.Stat(targetReal)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	targetReal, err = filepath.Abs(targetReal)
	if err != nil {
		return false
	}
	for _, root := range allowed {
		rootReal, err := filepath.EvalSymlinks(root)
		if err != nil {
			continue
		}
		rootReal, err = filepath.Abs(rootReal)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(rootReal, targetReal)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func hasParentSegment(path string) bool {
	for _, segment := range strings.Split(path, string(filepath.Separator)) {
		if segment == ".." {
			return true
		}
	}
	return false
}

type Attachment struct {
	Name     string `json:"name"`
	Loaded   bool   `json:"loaded"`
	Attached bool   `json:"attached"`
	Reason   string `json:"reason,omitempty"`
}
