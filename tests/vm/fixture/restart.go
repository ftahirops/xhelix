//go:build linux && xhelix_vm

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/nativecontrol"
	"github.com/xhelix/xhelix/pkg/secretrelease"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
	"golang.org/x/sys/unix"
)

const defaultNativeWarmup = 2 * time.Second

type guestDaemon struct {
	cmd     *exec.Cmd
	done    chan error
	joined  bool
	started time.Time
}

func startGuestDaemon(log *os.File) *guestDaemon {
	command := exec.Command("/usr/local/bin/xhelix", "run", "--config", base+"/daemon.yaml")
	command.Stdout, command.Stderr = log, log
	d := &guestDaemon{cmd: command, done: make(chan error, 1), started: time.Now()}
	must(command.Start())
	// Each goroutine owns one immutable command/channel pair, never the
	// controller's replaceable current-daemon variable.
	go func(cmd *exec.Cmd, done chan error) { done <- cmd.Wait() }(command, d.done)
	return d
}
func (d *guestDaemon) cleanup() {
	if d == nil || d.joined {
		return
	}
	_ = d.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-d.done:
	case <-time.After(5 * time.Second):
		_ = d.cmd.Process.Kill()
		select {
		case <-d.done:
		case <-time.After(5 * time.Second):
			panic("owned daemon failed to join after bounded kill fallback; VM unqualified")
		}
	}
	d.joined = true
}
func (d *guestDaemon) stopClean(label string) {
	if d == nil || d.joined {
		panic("clean stop requires current live daemon owner")
	}
	must(d.cmd.Process.Signal(syscall.SIGTERM))
	select {
	case e := <-d.done:
		d.joined = true
		must(e)
	case <-time.After(10 * time.Second):
		panic("actual daemon clean stop deadline exceeded")
	}
	if _, e := os.Lstat("/run/native/secret.sock"); !os.IsNotExist(e) {
		panic("clean daemon stop retained native listener path")
	}
	fmt.Println("VM_CHECK_PASS actual_daemon_clean_stop_" + label)
}
func (d *guestDaemon) waitReady(ctx context.Context) {
	for until := time.Now().Add(12 * time.Second); time.Now().Before(until); {
		var status daemonStatus
		if rpc(ctx, "native.release.status", struct{}{}, &status) == nil && status.Health.Ready {
			if time.Since(d.started) < defaultNativeWarmup || len(status.Health.Sources) == 0 {
				panic("native readiness skipped default warmup")
			}
			for _, source := range status.Health.Sources {
				if !source.Seen || source.Samples < 2 || source.FirstBootNS == 0 || source.ObservedBootNS < source.FirstBootNS {
					panic("native readiness lacks repeated source evidence")
				}
			}
			return
		}
		select {
		case e := <-d.done:
			d.joined = true
			panic(fmt.Sprintf("real daemon exited before readiness: %v", e))
		case <-ctx.Done():
			panic(ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	panic("native daemon not ready within bounded startup deadline")
}
func (d *guestDaemon) proveDefaultWarmupAbsent() {
	// The production protected JSON has no custom timing knob: this probes
	// its effective default interval from process Start, not an invented
	// internal fence-start timestamp. Stop probing before readiness so empty
	// probe connections cannot pollute actual request counters/audits.
	if time.Since(d.started) >= defaultNativeWarmup {
		panic("startup socket window elapsed before any probe; VM unqualified")
	}
	probes := 0
	var first, last time.Duration
	for time.Now().Before(d.started.Add(defaultNativeWarmup)) {
		at := time.Since(d.started)
		connection, e := net.DialTimeout("unixpacket", "/run/native/secret.sock", 20*time.Millisecond)
		if e == nil {
			connection.Close()
			panic("native socket accepted a connection during default startup warmup")
		}
		if _, e := os.Lstat("/run/native/secret.sock"); !os.IsNotExist(e) {
			panic("native socket existed during default startup warmup")
		}
		if probes == 0 {
			first = at
		}
		last = at
		probes++
		time.Sleep(10 * time.Millisecond)
	}
	if probes < 2 || first > 250*time.Millisecond || last < 1500*time.Millisecond {
		panic("startup socket probe sampling incomplete; VM unqualified")
	}
	fmt.Printf("VM_CHECK_PASS native_socket_unavailable_default_two_second_startup_interval probes=%d first_ms=%d last_ms=%d\n", probes, first.Milliseconds(), last.Milliseconds())
}
func inboxSnapshot(ctx context.Context) durableReply {
	for ctx.Err() == nil {
		var inbox durableReply
		must(rpc(ctx, "alerts.durable", map[string]int{"limit": 16}, &inbox))
		if !inbox.Enabled || inbox.Stats.Errors != 0 || inbox.Stats.Records > 16 {
			panic("bounded fixture journal snapshot incomplete or unhealthy")
		}
		// The public RPC reads records and stats separately. Retry a concurrent
		// terminal-commit boundary rather than pretending those are atomic.
		if inbox.Stats.Records == int64(len(inbox.Records)) {
			return inbox
		}
		time.Sleep(5 * time.Millisecond)
	}
	panic("fixture journal snapshot did not settle before context deadline")
}
func jsonEqual(a, b any) bool {
	left, e := json.Marshal(a)
	must(e)
	right, e := json.Marshal(b)
	must(e)
	return bytes.Equal(left, right)
}

func restartLiveDaemon(ctx context.Context, current **guestDaemon, log *os.File, started parentReply, appFD int, phase string) {
	var beforeBinding secretrelease.ConfinementBindingState
	must(rpc(ctx, "native.confinement.bindings", struct{}{}, &beforeBinding))
	var beforeOwner nativecontrol.State
	must(rpc(ctx, "native.authority.inspect", struct{}{}, &beforeOwner))
	beforeInbox := inboxSnapshot(ctx)
	ref := started.Receipt.Launch.Process
	receiptPath := fmt.Sprintf("/var/lib/native-receipts/%d-%d-%d.json", ref.PID, ref.StartBootNS, ref.CgroupID)
	paths := []string{receiptPath, "/var/lib/xhelix-vm/workload.json", base + "/bootstrap.json", base + "/daemon.yaml", base + "/confinement.json", base + "/grants.json", base + "/catalog.json", base + "/workload.json"}
	hashes := map[string]string{}
	for _, path := range paths {
		hashes[path] = sha(path)
	}
	evidence := started.Receipt.Launch.Evidence
	if evidence == nil {
		panic("restart proof requires exact supervisor receipt")
	}
	parentFD, e := unix.PidfdOpen(int(evidence.ParentProcess.PID), 0)
	must(e)
	defer unix.Close(parentFD)
	watchFD, e := unix.PidfdOpen(int(evidence.WatchdogProcess.PID), 0)
	must(e)
	defer unix.Close(watchFD)
	checkAlive := func() {
		pidfdLive(appFD, "app across clean restart")
		pidfdLive(parentFD, "parent across clean restart")
		pidfdLive(watchFD, "watchdog across clean restart")
	}
	checkAlive()
	(*current).stopClean(phase)
	checkAlive()
	*current = startGuestDaemon(log)
	(*current).proveDefaultWarmupAbsent()
	checkAlive()
	(*current).waitReady(ctx)
	checkAlive()
	var afterBinding secretrelease.ConfinementBindingState
	must(rpc(ctx, "native.confinement.bindings", struct{}{}, &afterBinding))
	if !jsonEqual(beforeBinding, afterBinding) {
		panic("clean restart changed signed binding store instance/history")
	}
	var afterOwner nativecontrol.State
	must(rpc(ctx, "native.authority.inspect", struct{}{}, &afterOwner))
	if beforeOwner.Target != afterOwner.Target || beforeOwner.Epoch != afterOwner.Epoch || !jsonEqual(beforeOwner.Owners, afterOwner.Owners) || !jsonEqual(beforeOwner.Holds, afterOwner.Holds) || !jsonEqual(beforeOwner.SessionRecoveries, afterOwner.SessionRecoveries) {
		panic("clean restart changed retained ownership authority semantics")
	}
	for _, path := range paths {
		if sha(path) != hashes[path] {
			panic("clean restart changed original receipt/manifest/configuration")
		}
	}
	afterInbox := inboxSnapshot(ctx)
	if !jsonEqual(beforeInbox.Records, afterInbox.Records) || beforeInbox.Stats.Records != afterInbox.Stats.Records || beforeInbox.Stats.Bytes != afterInbox.Stats.Bytes {
		panic("clean restart lost or mutated committed authorization/audit prefix")
	}
	var status daemonStatus
	must(rpc(ctx, "native.release.status", struct{}{}, &status))
	if status.Socket.SecretPacketsWritten != 0 || status.Socket.Denied != 0 {
		panic("new daemon counters not isolated from durable journal state")
	}
	fmt.Println("VM_CHECK_PASS clean_restart_retains_exact_live_identity_binding_receipt_lease_journal_" + phase)
}
func verifyAdditionalAudit(parent context.Context, before durableReply, process workloadidentity.ProcessRef, scope workloadidentity.Scope, grantID, kind string) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	known := map[string]int{}
	for index, record := range before.Records {
		known[record.ID] = index
	}
	for ctx.Err() == nil {
		after := inboxSnapshot(ctx)
		newRecords, audits, authorizations, retained := 0, 0, 0, 0
		for _, stored := range after.Records {
			if index, exists := known[stored.ID]; exists {
				prior := before.Records[index]
				if !bytes.Equal(stored.Alert, prior.Alert) || !stored.AcceptedAt.Equal(prior.AcceptedAt) {
					panic("phase overwrote existing durable consumption/evidence receipt")
				}
				retained++
				continue
			}
			newRecords++
			var decoded struct {
				Rule  string `json:"rule_id"`
				Event struct {
					Raw  secretrelease.NativeAuditRecord `json:"raw"`
					Tags map[string]string               `json:"tags"`
				} `json:"event"`
			}
			must(json.Unmarshal(stored.Alert, &decoded))
			if stored.ID == grantID {
				if kind != "success" || decoded.Rule != "secret.release_authorized" {
					panic("denied capability acquired durable authorization")
				}
				authorizations++
				continue
			}
			r := decoded.Event.Raw
			if !strings.HasPrefix(decoded.Rule, "native.secret.") || r.Actor.Process == nil || *r.Actor.Process != process || r.Actor.UID != 10001 || r.Actor.Source != "kernel_identity_and_signed_intent_at_request" || r.Actor.Scope == nil || *r.Actor.Scope != scope || r.ApplicationReceipt != "unknown" || decoded.Event.Tags["learnable"] != "false" {
				panic("new phase audit lacks exact qualified non-learning actor")
			}
			valid := false
			switch kind {
			case "success":
				valid = decoded.Rule == "native.secret.packet_written" && r.Outcome == "packet_written" && r.Code == "" && r.AuthorizationAccepted && r.AuthorizationID == grantID && r.Effect == "packet_written"
			case "replay":
				valid = decoded.Rule == "native.secret.denied" && r.Outcome == "denied" && r.Code == secretrelease.NativeAuditReplayDenied && !r.AuthorizationAccepted && r.Effect == "not_attempted"
			case "retired":
				valid = decoded.Rule == "native.secret.failed" && r.Outcome == "operational_failure" && r.Code == secretrelease.NativeAuditOperationalFailure && r.Stage == "measured_binding_active_admission" && !r.AuthorizationAccepted && r.Effect == "not_attempted"
			}
			if !valid {
				panic("new phase native audit misclassified actual effect")
			}
			audits++
		}
		expected := 1
		if kind == "success" {
			expected = 2
		}
		if retained != len(known) {
			panic("phase lost existing durable consumption/evidence prefix")
		}
		if audits == 1 && newRecords == expected && after.Stats.Records == before.Stats.Records+int64(expected) && ((kind == "success" && authorizations == 1) || (kind != "success" && authorizations == 0)) {
			fmt.Println("VM_CHECK_PASS exact_new_durable_phase_outcome_" + kind)
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	panic("new phase authorization/terminal audit delta incomplete")
}
func newGrant(original secretrelease.SignedGrant, key ed25519.PrivateKey) secretrelease.SignedGrant {
	grant := original.Grant
	var nonce [16]byte
	_, e := rand.Read(nonce[:])
	must(e)
	grant.Nonce = hex.EncodeToString(nonce[:])
	grant.IssuedAt = time.Now().UTC().Add(-time.Second)
	grant.ExpiresAt = time.Now().UTC().Add(time.Minute)
	signed, e := secretrelease.Sign(grant, "grant", key)
	must(e)
	if secretrelease.ID(signed) == secretrelease.ID(original) || signed.Grant.Binding != original.Grant.Binding {
		panic("fresh phase grant was replayed or wrong-scoped")
	}
	return signed
}
func phaseFetch(ctx context.Context, input io.Writer, scan *bufio.Scanner, started parentReply, grant secretrelease.SignedGrant, kind string, writes, denials uint64) {
	before := inboxSnapshot(ctx)
	must(json.NewEncoder(input).Encode(grant))
	if !scan.Scan() {
		panic("actual phase application fetch response missing")
	}
	var reply parentReply
	must(json.Unmarshal(scan.Bytes(), &reply))
	if reply.Stage != "result" || reply.Result["stage"] != "fetch" {
		panic("phase result was not an actual application fetch")
	}
	if kind == "success" {
		sum := sha256.Sum256(bytes.Repeat([]byte{0x5a}, 64<<10))
		if reply.Result["ok"] != true || reply.Result["bytes"] != float64(64<<10) || reply.Result["sha256"] != hex.EncodeToString(sum[:]) {
			panic("fresh active post-restart grant failed exact plaintext/digest proof")
		}
	} else if reply.Result["ok"] != false || reply.Result["bytes"] != float64(0) || reply.Result["error"] == nil {
		panic("post-restart denied grant returned plaintext or no actual denial")
	}
	verifyAdditionalAudit(ctx, before, started.Receipt.Launch.Process, started.Receipt.Launch.Binding.Scope, secretrelease.ID(grant), kind)
	var status daemonStatus
	must(rpc(ctx, "native.release.status", struct{}{}, &status))
	if !status.Health.Ready || status.Socket.SecretPacketsWritten != writes || status.Socket.Denied != denials {
		panic("phase violated exact per-daemon write/denial counters or health")
	}
}
