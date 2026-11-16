//go:build linux

package secretrelease

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/credbroker"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/runtimecontext"
	"github.com/xhelix/xhelix/pkg/taskprobe"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
	"golang.org/x/sys/unix"
)

const nativePythonPeer = `import sys,socket,json,base64,os,array
print("READY",flush=True)
spec=json.loads(sys.stdin.readline())
mode=spec["mode"]
if mode=="capacity":
 conns=[]
 for index in range(3):
  sock=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET);sock.settimeout(4);sock.connect(spec["path"]);conns.append(sock)
  try:
   sock.send(json.dumps({"version":1}).encode());answer=sock.recv(16384)
  except (BrokenPipeError,ConnectionResetError):answer=b""
  if index<2:json.loads(answer)
 print("RESULT:"+base64.b64encode(answer).decode(),flush=True)
 sys.exit(0)
for turn in range(2 if mode=="replay" else 1):
 s=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET)
 s.settimeout(4)
 s.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)
 s.connect(spec["path"])
 opening=json.dumps({"version":1}).encode()
 if mode=="management":
  s.send(json.dumps({"version":1,"method":"quarantine","pid":1}).encode());print("RESULT:"+base64.b64encode(s.recv(70000)).decode(),flush=True);break
 if mode=="fork-open":
  pid=os.fork()
  if pid==0:
   s.send(opening);print("RESULT:"+base64.b64encode(s.recv(70000)).decode(),flush=True);os._exit(0)
  os.waitpid(pid,0);break
 if mode=="rights":
  fd=os.open("/dev/null",os.O_RDONLY)
  s.sendmsg([opening],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array("i",[fd]))]);os.close(fd)
  print("RESULT:"+base64.b64encode(s.recv(70000)).decode(),flush=True);break
 if mode=="oversize":
  s.send(b"x"*20000);print("RESULT:"+base64.b64encode(s.recv(70000)).decode(),flush=True);break
 s.send(opening)
 challenge=json.loads(s.recv(16384))
 print("CHALLENGE",flush=True)
 if mode in ("timeout","hold"):
  print("RESULT:"+base64.b64encode(s.recv(70000)).decode(),flush=True);break
 approval=json.loads(sys.stdin.readline())
 response={"version":1,"challenge":challenge["challenge"],"approval":approval}
 if mode=="bad-challenge":response["challenge"]=""
 if mode=="fork-request":
  pid=os.fork()
  if pid==0:
   s.send(json.dumps(response).encode());print("RESULT:"+base64.b64encode(s.recv(70000)).decode(),flush=True);os._exit(0)
  os.waitpid(pid,0);break
 s.send(json.dumps(response).encode())
 print("RESULT:"+base64.b64encode(s.recv(70000)).decode(),flush=True)
 s.close()
`

func TestNativeSocketChecksSenderChallengeAndGrant(t *testing.T) {
	for _, mode := range []string{"success", "replay", "bad-challenge", "wrong-purpose", "fork-open", "fork-request", "rights", "oversize", "timeout", "hold", "capacity", "management", "post-write-error", "panic-after-write", "panic-before-write", "source-loss", "source-old", "source-uid", "source-birth", "probe-only", "source-during-gate", "audit-emitter-panic"} {
		t.Run(mode, func(t *testing.T) {
			python, err := exec.LookPath("python3")
			if err != nil {
				t.Skip("native subprocess protocol fixture requires python3")
			}
			setpriv, err := exec.LookPath("setpriv")
			if err != nil {
				t.Skip("native credential fixture requires setpriv")
			}
			f := newFixture(t)
			observer, probe, _ := livePeerFixture(t)
			probe.Close()
			args := []string{"--no-new-privs"}
			uid := uint32(os.Getuid())
			if os.Geteuid() == 0 {
				uid = 65534
				args = append(args, "--reuid=65534", "--regid=65534", "--clear-groups")
			}
			args = append(args, python, "-u", "-c", nativePythonPeer)
			command := exec.Command(setpriv, args...)
			command.Dir = "/"
			command.Env = []string{"PATH=/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE=1"}
			command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			stdin, err := command.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			stdout, err := command.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			var stderr bytes.Buffer
			command.Stderr = &stderr
			if err := command.Start(); err != nil {
				t.Fatal(err)
			}
			var once sync.Once
			stop := func() {
				once.Do(func() { unix.Kill(-command.Process.Pid, unix.SIGKILL); stdin.Close(); _ = command.Wait() })
			}
			t.Cleanup(stop)
			scan := bufio.NewScanner(stdout)
			scan.Buffer(make([]byte, 1024), 128<<10)
			line := func() string {
				t.Helper()
				out := make(chan string, 1)
				go func() {
					if scan.Scan() {
						out <- scan.Text()
					} else {
						out <- ""
					}
				}()
				select {
				case text := <-out:
					if text == "" {
						stop()
						t.Fatal("native peer exited", stderr.String())
					}
					return text
				case <-time.After(6 * time.Second):
					stop()
					t.Fatal("native peer stalled", stderr.String())
					return ""
				}
			}
			if line() != "READY" {
				t.Fatal("native fixture did not start")
			}
			initial, err := observer.Pin(uint32(command.Process.Pid), uid)
			if err != nil {
				t.Fatal(err)
			}
			snapshot, err := initial.Snapshot()
			initial.Close()
			if err != nil {
				t.Fatal(err)
			}
			b := f.signed.Grant.Binding
			b.BootID = snapshot.BootID
			b.UID = uid
			ref := workloadidentity.ProcessRef{PID: uint32(command.Process.Pid), StartBootNS: 1, CgroupID: snapshot.CgroupID}
			pub, key, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			registry, err := workloadidentity.Open(workloadidentity.Config{Path: filepath.Join(t.TempDir(), "socket-identity.json"), NodeID: b.NodeID, BootID: b.BootID, Policy: workloadidentity.Policy{Version: 1, Signers: map[string]workloadidentity.TrustGrant{"deployment": {PublicKey: pub, Floors: []workloadidentity.Floor{{Scope: b.Scope, BootID: b.BootID, CgroupIDs: []uint64{ref.CgroupID}}}}}}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { registry.Close() })
			observe := func() {
				t.Helper()
				at, err := runtimecontext.BootNS()
				if err != nil {
					t.Fatal(err)
				}
				event := model.NewEvent("ebpf.file", model.SeverityInfo)
				event.PID = ref.PID
				event.UID = uid
				event.CGroupID = ref.CgroupID
				event.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: b.BootID, StartBootNS: ref.StartBootNS, EventBootNS: at}
				registry.ObserveAndEnrich(&event)
			}
			observe()
			now := time.Now().UTC()
			intent, err := workloadidentity.Sign(workloadidentity.Manifest{NodeID: b.NodeID, BootID: b.BootID, Scope: b.Scope, Generation: b.Generation, DeploymentDigest: b.DeploymentDigest, Role: b.Scope.Role, Action: "bind", Sequence: 1, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Hour), Processes: []workloadidentity.ProcessRef{ref}}, "deployment", key)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := registry.Apply(intent); err != nil {
				t.Fatal(err)
			}
			b.ManifestHash = workloadidentity.Hash(intent)
			cfg := f.cfg
			cfg.BootID = b.BootID
			authority := cfg.Policy.Authorities[f.signed.Signer]
			authority.Floors[0] = b
			cfg.Policy.Authorities[f.signed.Signer] = authority
			engine, err := New(cfg, f.broker, f.journal, admitGate, registry)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "post-write-error" || mode == "panic-after-write" || mode == "panic-before-write" {
				engine.gate = gateFunc(func(gateCtx context.Context, _ workloadidentity.ObservedProcess, _ Grant, fn func(context.Context) error) error {
					if mode == "panic-before-write" {
						panic("fixture admission panic")
					}
					if err := fn(gateCtx); err != nil {
						return err
					}
					if mode == "panic-after-write" {
						panic("fixture post-write panic")
					}
					return fmt.Errorf("fixture post-write status failure")
				})
			}
			catalog, err := NewCatalog(map[string]*credbroker.SealedFile{b.SecretID: f.sf})
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(socketTestDir(t), "native.sock")
			timeout := 3 * time.Second
			if mode == "timeout" {
				timeout = 150 * time.Millisecond
			}
			probeSource := &socketTestProbe{boot: b.BootID, snapshot: taskprobe.Snapshot{PID: ref.PID, UID: uid, CgroupID: ref.CgroupID, StartBootNS: ref.StartBootNS}}
			if mode == "source-during-gate" {
				engine.gate = gateFunc(func(gateCtx context.Context, _ workloadidentity.ObservedProcess, _ Grant, fn func(context.Context) error) error {
					probeSource.setMode("source-loss")
					return fn(gateCtx)
				})
			}
			auditProbe := newNativeAuditWireProbe(t, b.Scope, registry, intent)
			engine.gate = auditProbe.guard(engine.gate)
			socketCfg := SocketConfig{Path: path, Timeout: timeout, TaskProbe: probeSource, Emit: auditProbe.emit}
			if mode == "audit-emitter-panic" {
				socketCfg.Emit = func(a model.Alert) { auditProbe.emit(a); panic("unsafe-emitter-payload-never-record") }
			}
			if mode == "capacity" {
				socketCfg.MaxConnections = 2
				socketCfg.PerUID = 2
			}
			server, err := NewSocketServer(socketCfg, engine, observer, catalog)
			if err != nil {
				t.Fatal(err)
			}
			if err := server.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				if err := server.Close(ctx); err != nil {
					t.Error(err)
				}
			})
			spec, _ := json.Marshal(map[string]string{"path": path, "mode": mode})
			if _, err := fmt.Fprintln(stdin, string(spec)); err != nil {
				t.Fatal(err)
			}
			turns := 1
			if mode == "replay" {
				turns = 2
			}
			for turn := 0; turn < turns; turn++ {
				stage := line()
				if stage == "CHALLENGE" {
					if strings.HasPrefix(mode, "source-") {
						probeSource.setMode(mode)
					}
					// A real peer is pinned, but kernel generation events remain synthetic.
					if mode != "probe-only" {
						observe()
					}
					grant := f.signed.Grant
					grant.Binding = b
					grant.Process = ref
					grant.IssuedAt = now.Add(-time.Second)
					grant.ExpiresAt = now.Add(time.Minute)
					if mode == "wrong-purpose" {
						grant.Binding.Purpose = "dump"
					}
					approval, err := Sign(grant, f.signed.Signer, f.key)
					if err != nil {
						t.Fatal(err)
					}
					if mode == "hold" {
						ctx, cancel := context.WithTimeout(context.Background(), time.Second)
						defer cancel()
						if err := server.Close(ctx); err != nil {
							t.Fatal(err)
						}
					}
					if mode != "timeout" && mode != "hold" {
						encoded, _ := json.Marshal(approval)
						if _, err := fmt.Fprintln(stdin, string(encoded)); err != nil {
							t.Fatal(err)
						}
					}
					stage = line()
				}
				if !strings.HasPrefix(stage, "RESULT:") {
					t.Fatal("unexpected native peer stage", stage)
				}
				packet, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stage, "RESULT:"))
				if err != nil {
					t.Fatal(err)
				}
				success := (mode == "success" || mode == "replay" || mode == "post-write-error" || mode == "panic-after-write" || mode == "probe-only" || mode == "audit-emitter-panic") && turn == 0
				if success {
					if string(packet) != "\x01fixture-sensitive-value" {
						t.Fatal("authorized native socket release failed", server.Stats())
					}
				} else if len(packet) > 1 || bytes.Contains(packet, []byte("fixture-sensitive-value")) {
					t.Fatal("denied native socket leaked data")
				}
			}
			stop()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := server.Close(ctx); err != nil {
				t.Fatal(err)
			}
			wanted := int64(0)
			if mode == "success" || mode == "replay" || mode == "post-write-error" || mode == "panic-after-write" || mode == "probe-only" || mode == "source-during-gate" || mode == "audit-emitter-panic" {
				wanted = 1
			}
			records, err := f.journal.Recent(context.Background(), 128)
			if err != nil {
				t.Fatal(err)
			}
			var authorizations int64
			for _, record := range records {
				var entry model.Alert
				if err := json.Unmarshal(record.Alert, &entry); err != nil {
					t.Fatal(err)
				}
				if entry.RuleID == "secret.release_authorized" {
					authorizations++
				}
			}
			auditProbe.verify(mode, records, server.Stats(), ref, uid, b.Scope)
			if mode == "audit-emitter-panic" {
				if server.CheckAudit(context.Background()) == nil || server.Stats().AuditFailures != 1 {
					t.Fatal("actual wire emitter panic left audit health ready")
				}
				select {
				case <-server.ctx.Done():
				default:
					t.Fatal("wire audit loss did not immediately withdraw request contexts")
				}
				if server.Start(context.Background()) == nil {
					t.Fatal("faulted socket restarted without a new reviewed lifecycle")
				}
				conn, dialErr := net.DialTimeout("unixpacket", path, 100*time.Millisecond)
				if dialErr == nil {
					conn.Close()
					t.Fatal("wire listener remained available after audit loss")
				}
			}

			if authorizations != wanted {
				t.Fatal("native socket crossed authorization consumption boundary", authorizations, wanted)
			}
			if mode == "capacity" && (server.Stats().Connections != 2 || server.Stats().Rejected == 0) {
				t.Fatal("native connection quota was not enforced", server.Stats())
			}
			if (mode == "post-write-error" || mode == "panic-after-write") && (server.Stats().ErrorsAfterWrite != 1 || server.Stats().SecretPacketsWritten != 1 || server.Stats().Denied != 0) {
				t.Fatal("completed write mislabeled as denied", server.Stats())
			}
			if (mode == "panic-before-write" || mode == "panic-after-write") && server.Stats().HandlerFailures != 1 {
				t.Fatal("handler panic was not accounted", server.Stats())
			}
			probeSource.mu.Lock()
			arms, closes := probeSource.arms, probeSource.closes
			probeSource.mu.Unlock()
			if arms != closes {
				t.Fatal("kernel task watch leaked", arms, closes)
			}
			if server.Stats().Active != 0 {
				t.Fatal("native socket connections did not drain")
			}
		})
	}
}
