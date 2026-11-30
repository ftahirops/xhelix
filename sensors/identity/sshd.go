// Package identity implements xhelix's authentication and session
// observability plane.
//
// Phase 5 ships:
//
//   - SSH log tailer (regex parser over /var/log/auth.log or /var/log/secure;
//     there is NO sd-journal source, so sender fields (_UID/_COMM/_EXE) that
//     would authenticate the writer are not available)
//   - sudo / su event tailer (same source)
//   - PAM bridge (Unix-socket receiver of pam_exec lines)
//
// All sources project to a uniform identity event with tags:
// service, user, target_user, src_ip, tty, session_id, outcome,
// method, key_fp.
package identity

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/boundedline"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/sensors"
)

// SSHTailer reads sshd log lines and projects to identity events.
//
// The default source is /var/log/auth.log (Debian/Ubuntu) and
// /var/log/secure (RHEL family). On hosts using journald, callers
// should point Path to a fifo fed by `journalctl -u sshd -f -o short`,
// or use a Phase-5b sd-journal binding.
type SSHTailer struct {
	Path string
	Host string
	open func(string) (*os.File, error) // optional source injection, set before Start

	mu      sync.Mutex
	out     chan<- model.Event
	life    lifecycle
	dropped atomic.Uint64
	// acceptedDropped counts "Accepted" login lines lost to a full event
	// channel or an unset sink: a login the session chain never saw.
	acceptedDropped atomic.Uint64
}

const (
	maxSSHLogRecordBytes = 64 * 1024
	sshLogReaderBytes    = 4 * 1024
)

// NewSSHTailer returns a tailer for the given path. path == "" picks
// /var/log/auth.log if it exists, else /var/log/secure.
func NewSSHTailer(path, host string) *SSHTailer {
	if path == "" {
		for _, candidate := range []string{"/var/log/auth.log", "/var/log/secure"} {
			if _, err := os.Stat(candidate); err == nil {
				path = candidate
				break
			}
		}
	}
	return &SSHTailer{Path: path, Host: host}
}

// Name implements sensors.Sensor.
func (s *SSHTailer) Name() string { return "identity.sshd" }

// Start opens the file, seeks to end, and tails for sshd lines.
// If Path is unavailable, Start logs and returns nil — degraded.
func (s *SSHTailer) Start(parent context.Context, out chan<- model.Event) error {
	return s.life.start(parent, "sshd", func(ctx context.Context) (func(), error) {
		if s.Path == "" {
			return nil, nil
		}
		s.mu.Lock()
		s.out = out
		s.mu.Unlock()
		return func() { s.run(ctx) }, nil
	})
}

// Stop cancels and joins the tailer, including closure of a blocked reader.
// A context error leaves the stopping generation available for another join.
func (s *SSHTailer) Stop(ctx context.Context) error {
	return s.life.stop(ctx)
}

// Health implements sensors.Sensor.
func (s *SSHTailer) Health() sensors.Health {
	dropped := s.dropped.Load()
	health := sensors.Health{Healthy: s.life.running.Load(), DropCount: dropped}
	if dropped > 0 {
		health.Reason = "SSH identity log input or event delivery was dropped"
	}
	return health
}

func (s *SSHTailer) run(ctx context.Context) {
	open := s.open
	if open == nil {
		open = func(path string) (*os.File, error) { return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) }
	}
	for ctx.Err() == nil {
		f, err := open(s.Path)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
			continue
		}
		_, _ = f.Seek(0, io.SeekEnd)
		tailOwnedFile(ctx, f, func() { s.tail(ctx, f) })
	}
}

func (s *SSHTailer) tail(ctx context.Context, f *os.File) {
	r := bufio.NewReaderSize(f, sshLogReaderBytes)
	var pending []byte
	discarding := false
	for ctx.Err() == nil {
		line, complete, nextDiscarding, oversized, err := boundedline.Read(r, pending, discarding, maxSSHLogRecordBytes)
		if oversized {
			s.dropped.Add(1)
		}
		pending, discarding = line, nextDiscarding
		if complete && !discarding {
			if ev, ok := ParseSSHDLine(string(line), s.Host); ok {
				s.deliver(ctx, ev)
			}
			pending = nil
		}
		if errors.Is(err, io.EOF) {
			// bufio.Reader retains EOF. Reset after each poll so appended log
			// bytes become visible while the partial record remains in pending.
			r.Reset(f)
			select {
			case <-ctx.Done():
				return
			case <-time.After(50 * time.Millisecond):
				continue
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *SSHTailer) deliver(ctx context.Context, ev model.Event) {
	s.mu.Lock()
	out := s.out
	s.mu.Unlock()
	if out == nil {
		s.dropped.Add(1)
		s.noteAcceptedDrop(ev)
		return
	}
	select {
	case out <- ev:
	case <-ctx.Done():
	default:
		s.dropped.Add(1)
		s.noteAcceptedDrop(ev)
	}
}

func (s *SSHTailer) noteAcceptedDrop(ev model.Event) {
	if ev.Tags["service"] == "sshd" && ev.Tags["outcome"] == "success" {
		s.acceptedDropped.Add(1)
	}
}

// AcceptedDropped is the number of sshd "Accepted" lines parsed but never
// delivered (channel full). The session chain reports it beside its ratios:
// a dropped login line means a session that cannot be bound.
func (s *SSHTailer) AcceptedDropped() uint64 { return s.acceptedDropped.Load() }

// Patterns we recognise. Each pattern produces an Event; unmatched
// lines are silently ignored (auth.log has many irrelevant entries).
// Each regex captures the daemon PID as the first group so the parsed
// event can carry ev.PID = the sshd/sudo/su process PID. This lets
// pkg/source.Minter.AttributeSource attach the new SourceAnchor to the
// live process, which is what enables proctree propagation to
// session-spawned descendants. Without the PID, the anchor mints but no
// child events ever inherit (audited 2026-05-24 — 12 SSH anchors had
// only 1 attributed event each, exactly the identity event itself).
// syslogPrefix anchors a pattern at the syslog TAG position: a traditional
// "Mmm [d]d hh:mm:ss host " or RFC 3339 "YYYY-MM-DDThh:mm:ss... host " header,
// then the program tag. Text that merely CONTAINS "sshd[123]: Accepted ..."
// inside another message body (e.g. `logger "x sshd[1]: Accepted ..."`, which
// syslog records as "host user: x sshd[1]: ...") does not match. Both the
// classic daemon tag "sshd" and OpenSSH >= 9.8's per-connection "sshd-session"
// are accepted.
//
// This does NOT authenticate the writer: any local user can write a line with
// a well-formed tag (`logger --id=<pid> -t sshd "Accepted ..."` or a datagram
// to /dev/log), and a file tail cannot tell. The consumer must therefore
// verify the logged pid against the kernel-observed process graph (see
// pkg/pipeline verifySSHLogin) before minting or binding anything.
const syslogPrefix = `^(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\S+)\s+\S+\s+`

var (
	reAccepted = regexp.MustCompile(
		syslogPrefix + `sshd(?:-session)?\[(\d+)\]: Accepted (\w+) for (\S+) from (\S+) port (\d+)`)
	reFailed = regexp.MustCompile(
		syslogPrefix + `sshd(?:-session)?\[(\d+)\]: Failed (\w+) for (\S+) from (\S+) port (\d+)`)
	reInvalid = regexp.MustCompile(
		syslogPrefix + `sshd(?:-session)?\[(\d+)\]: Invalid user (\S+) from (\S+)`)
	reSudo = regexp.MustCompile(
		`sudo\[(\d+)\]:\s+(\S+) : TTY=(\S+)\s+;\s+PWD=(\S+)\s+;\s+USER=(\S+)\s+;\s+COMMAND=(.+)$`)
	reSu = regexp.MustCompile(
		`su\[(\d+)\]:\s+\(to\s+(\S+)\)\s+(\S+)\s+on\s+(\S+)`)
)

// ParseSSHDLine extracts a model.Event from a single auth log line.
// Returns ok=false for lines we don't recognise.
//
// Also handles sudo/su lines so a single tailer can drive both
// sources. v0.2 may split these into dedicated sensors.
func ParseSSHDLine(line, host string) (model.Event, bool) {
	line = strings.TrimRight(line, "\r\n")

	if m := reAccepted.FindStringSubmatch(line); m != nil {
		ev := model.NewEvent("identity.sshd", model.SeverityInfo)
		ev.Host = host
		ev.PID = parsePID(m[1])
		ev.Tags["service"] = "sshd"
		ev.Tags["outcome"] = "success"
		ev.Tags["method"] = m[2]
		ev.Tags["user"] = m[3]
		ev.Tags["src_ip"] = m[4]
		ev.Tags["src_port"] = m[5]
		return ev, true
	}
	if m := reFailed.FindStringSubmatch(line); m != nil {
		ev := model.NewEvent("identity.sshd", model.SeverityWarn)
		ev.Host = host
		ev.PID = parsePID(m[1])
		ev.Tags["service"] = "sshd"
		ev.Tags["outcome"] = "failure"
		ev.Tags["method"] = m[2]
		ev.Tags["user"] = m[3]
		ev.Tags["src_ip"] = m[4]
		ev.Tags["src_port"] = m[5]
		return ev, true
	}
	if m := reInvalid.FindStringSubmatch(line); m != nil {
		ev := model.NewEvent("identity.sshd", model.SeverityNotice)
		ev.Host = host
		ev.PID = parsePID(m[1])
		ev.Tags["service"] = "sshd"
		ev.Tags["outcome"] = "invalid_user"
		ev.Tags["user"] = m[2]
		ev.Tags["src_ip"] = m[3]
		return ev, true
	}
	if m := reSudo.FindStringSubmatch(line); m != nil {
		ev := model.NewEvent("identity.sudo", model.SeverityNotice)
		ev.Host = host
		ev.PID = parsePID(m[1])
		ev.Tags["service"] = "sudo"
		ev.Tags["user"] = m[2]
		ev.Tags["tty"] = m[3]
		ev.Tags["pwd"] = m[4]
		ev.Tags["target_user"] = m[5]
		ev.Tags["command"] = m[6]
		return ev, true
	}
	if m := reSu.FindStringSubmatch(line); m != nil {
		ev := model.NewEvent("identity.su", model.SeverityNotice)
		ev.Host = host
		ev.PID = parsePID(m[1])
		ev.Tags["service"] = "su"
		ev.Tags["target_user"] = m[2]
		ev.Tags["user"] = m[3]
		ev.Tags["tty"] = m[4]
		return ev, true
	}
	return model.Event{}, false
}

// parsePID parses a decimal PID string into uint32. Returns 0 on any
// error; callers treat 0 as "PID unknown" and skip proctree attribution.
func parsePID(s string) uint32 {
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0
	}
	return uint32(n)
}
