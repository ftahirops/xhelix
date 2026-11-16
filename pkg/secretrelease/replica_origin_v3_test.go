package secretrelease

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

type replicaOriginV3Fixture struct {
	origin                    SignedReplicaLaunchOriginV3
	admission                 SignedReplicaConfinementAdmissionV3
	launcherKey, admissionKey ed25519.PrivateKey
	at                        time.Time
}

func newReplicaOriginV3Fixture(t *testing.T) replicaOriginV3Fixture {
	t.Helper()
	grant, _, at := nativeGrantV3Fixture(t)
	g := grant.Grant
	f := replicaOriginV3Fixture{at: at, launcherKey: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{61}, 32)), admissionKey: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{62}, 32))}
	id := ReplicaNativeIdentityV3{Target: g.Target, RoleEpoch: g.RoleEpoch, Generation: g.Generation, GenerationApprovalDigest: g.GenerationApprovalDigest, DeploymentDigest: g.DeploymentDigest, BindingID: g.BindingID, LifetimeAdmissionDigest: g.LifetimeAdmissionDigest, Process: g.Process, StartTicks: 9007199254740993, SessionNonce: strings.Repeat("1", 64), UID: g.UID, GID: 10001, ConfinementFloorDigest: strings.Repeat("2", 64)}
	var err error
	f.admission, err = SignReplicaConfinementAdmissionV3(ReplicaConfinementAdmissionV3{Version: 3, Identity: id, Fence: workloadidentity.ReplicaFence{StoreInstance: strings.Repeat("3", 64), ExpectedRevision: 9007199254740995, ExpectedHash: strings.Repeat("4", 64)}, IssuedAt: at, ExpiresAt: at.Add(time.Hour)}, "deployer", f.admissionKey)
	if err != nil {
		t.Fatal(err)
	}
	e := ReplicaLaunchEvidenceV3{HelperSHA256: strings.Repeat("5", 64), AppSHA256: strings.Repeat("6", 64), ExeDevice: 7, ExeInode: 9007199254740997, ParentProcess: workloadidentity.ProcessRef{PID: 50, StartBootNS: 9007199254740999, CgroupID: 1}, ParentStartTicks: 53, WatchdogProcess: workloadidentity.ProcessRef{PID: 51, StartBootNS: 9007199254741001, CgroupID: 1}, WatchdogStartTicks: 55, WatchdogExeDevice: 7, WatchdogExeInode: 9007199254741003, HostNamespaces: HostNamespaces{PID: 11, Cgroup: 12, User: 13, Mount: 14}, RealUID: id.UID, EffectiveUID: id.UID, SavedUID: id.UID, FilesystemUID: id.UID, RealGID: id.GID, EffectiveGID: id.GID, SavedGID: id.GID, FilesystemGID: id.GID, SupplementaryGroups: []uint32{}, NoNewPrivileges: true, ExecMethod: ConfinementPinnedExecMethod}
	f.origin, err = SignReplicaLaunchOriginV3(ReplicaLaunchOriginV3{Version: 3, Identity: id, AdmissionDigest: HashReplicaConfinementAdmissionV3(f.admission), Evidence: e, IssuedAt: at.Add(time.Second), ExpiresAt: at.Add(time.Hour)}, "launcher", f.launcherKey)
	if err != nil {
		t.Fatal(err)
	}
	f.at = at.Add(2 * time.Second)
	return f
}

func TestReplicaOriginV3IndependentRoundTripExactIdentityAndHistoricalTime(t *testing.T) {
	f := newReplicaOriginV3Fixture(t)
	aRaw, _ := json.Marshal(f.admission)
	oRaw, _ := json.Marshal(f.origin)
	a, e := DecodeReplicaConfinementAdmissionV3(aRaw)
	if e != nil {
		t.Fatal(e)
	}
	o, e := DecodeReplicaLaunchOriginV3(oRaw)
	if e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(o, f.origin) || !reflect.DeepEqual(a, f.admission) || o.Origin.Identity.StartTicks != 9007199254740993 || a.Admission.Fence.ExpectedRevision != 9007199254740995 || o.Origin.Evidence.ExeInode != 9007199254740997 || o.Origin.Evidence.ParentProcess.StartBootNS != 9007199254740999 {
		t.Fatal("origin identity/large integer changed")
	}
	if e := VerifyReplicaOriginAdmissionV3(o, a, f.launcherKey.Public().(ed25519.PublicKey), f.admissionKey.Public().(ed25519.PublicKey), f.at); e != nil {
		t.Fatal(e)
	}
	if VerifyReplicaLaunchOriginV3(o, f.launcherKey.Public().(ed25519.PublicKey), o.Origin.ExpiresAt) == nil {
		t.Fatal("expired origin treated as current payload")
	}
	if e := VerifyReplicaLaunchOriginV3(o, f.launcherKey.Public().(ed25519.PublicKey), f.at); e != nil {
		t.Fatal("trusted historical acceptance cannot verify", e)
	}
	// A signature at historical time still provides no current key, lease,
	// kernel-origin or native-release authority.
	if HashReplicaLaunchOriginV3(o) == HashReplicaConfinementAdmissionV3(a) {
		t.Fatal("origin/admission hash domains alias")
	}
	changed := o
	changed.Signature = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 64))
	if HashReplicaLaunchOriginV3(changed) == HashReplicaLaunchOriginV3(o) {
		t.Fatal("signature replacement aliases accepted origin")
	}
	changed.Signature = ""
	if HashReplicaLaunchOriginV3(changed) != "" {
		t.Fatal("missing signature hashed as signed origin")
	}
}

func TestReplicaOriginV3ExactCongruenceAndIndependentKeys(t *testing.T) {
	f := newReplicaOriginV3Fixture(t)
	for name, mutate := range map[string]func(*ReplicaNativeIdentityV3){
		"tenant":     func(i *ReplicaNativeIdentityV3) { i.Target.Scope.Tenant = "victim" },
		"role":       func(i *ReplicaNativeIdentityV3) { i.Target.Scope.Role = "other" },
		"epoch":      func(i *ReplicaNativeIdentityV3) { i.RoleEpoch++ },
		"generation": func(i *ReplicaNativeIdentityV3) { i.Generation++ },
		"approval":   func(i *ReplicaNativeIdentityV3) { i.GenerationApprovalDigest = strings.Repeat("7", 64) },
		"binding":    func(i *ReplicaNativeIdentityV3) { i.BindingID = strings.Repeat("7", 64) },
		"lifetime":   func(i *ReplicaNativeIdentityV3) { i.LifetimeAdmissionDigest = strings.Repeat("7", 64) },
		"birth":      func(i *ReplicaNativeIdentityV3) { i.Process.StartBootNS++ },
		"cgroup":     func(i *ReplicaNativeIdentityV3) { i.Process.CgroupID++ },
		"session":    func(i *ReplicaNativeIdentityV3) { i.SessionNonce = strings.Repeat("7", 64) },
		"UID":        func(i *ReplicaNativeIdentityV3) { i.UID++ },
		"floor":      func(i *ReplicaNativeIdentityV3) { i.ConfinementFloorDigest = strings.Repeat("7", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			a := f.admission.Admission
			mutate(&a.Identity)
			changed, e := SignReplicaConfinementAdmissionV3(a, f.admission.Signer, f.admissionKey)
			if e != nil {
				t.Fatal(e)
			}
			if VerifyReplicaConfinementAdmissionV3(changed, f.admissionKey.Public().(ed25519.PublicKey), f.at) != nil {
				t.Fatal("valid distinct assertion cannot be verified")
			}
			if MatchReplicaOriginAdmissionV3(f.origin, changed) == nil {
				t.Fatal("different independent admission credited to origin")
			}
		})
	}
	if VerifyReplicaOriginAdmissionV3(f.origin, f.admission, f.launcherKey.Public().(ed25519.PublicKey), f.launcherKey.Public().(ed25519.PublicKey), f.at) == nil {
		t.Fatal("same key credited as independent authority")
	}
	a, e := SignReplicaConfinementAdmissionV3(f.admission.Admission, f.origin.Signer, f.admissionKey)
	if e != nil {
		t.Fatal(e)
	}
	if VerifyReplicaOriginAdmissionV3(f.origin, a, f.launcherKey.Public().(ed25519.PublicKey), f.admissionKey.Public().(ed25519.PublicKey), f.at) == nil {
		t.Fatal("same signer identity credited as independent")
	}
	o := f.origin.Origin
	o.AdmissionDigest = strings.Repeat("0", 64)
	s, e := SignReplicaLaunchOriginV3(o, f.origin.Signer, f.launcherKey)
	if e != nil {
		t.Fatal(e)
	}
	if MatchReplicaOriginAdmissionV3(s, f.admission) == nil {
		t.Fatal("arbitrary origin admission digest accepted")
	}
	o = f.origin.Origin
	o.IssuedAt = f.admission.Admission.IssuedAt.Add(-time.Second)
	s, e = SignReplicaLaunchOriginV3(o, f.origin.Signer, f.launcherKey)
	if e != nil {
		t.Fatal(e)
	}
	if MatchReplicaOriginAdmissionV3(s, f.admission) == nil {
		t.Fatal("origin predates independent approval")
	}
}

func TestReplicaOriginV3EvidenceAndIdentityShapeDenyEvenSigned(t *testing.T) {
	f := newReplicaOriginV3Fixture(t)
	mutations := map[string]func(*ReplicaLaunchOriginV3){
		"V2":                     func(o *ReplicaLaunchOriginV3) { o.Version = 2 },
		"versionzero":            func(o *ReplicaLaunchOriginV3) { o.Version = 0 },
		"zeroUID":                func(o *ReplicaLaunchOriginV3) { o.Identity.UID = 0 },
		"zeroGID":                func(o *ReplicaLaunchOriginV3) { o.Identity.GID = 0 },
		"noTicks":                func(o *ReplicaLaunchOriginV3) { o.Identity.StartTicks = 0 },
		"noFloor":                func(o *ReplicaLaunchOriginV3) { o.Identity.ConfinementFloorDigest = "" },
		"UIDmismatch":            func(o *ReplicaLaunchOriginV3) { o.Evidence.SavedUID++ },
		"GIDmismatch":            func(o *ReplicaLaunchOriginV3) { o.Evidence.FilesystemGID++ },
		"noNNP":                  func(o *ReplicaLaunchOriginV3) { o.Evidence.NoNewPrivileges = false },
		"caps":                   func(o *ReplicaLaunchOriginV3) { o.Evidence.CapBounding = 1 },
		"groupsUnknown":          func(o *ReplicaLaunchOriginV3) { o.Evidence.SupplementaryGroups = nil },
		"supplementaryRoot":      func(o *ReplicaLaunchOriginV3) { o.Evidence.SupplementaryGroups = []uint32{0} },
		"appImageUnknown":        func(o *ReplicaLaunchOriginV3) { o.Evidence.AppSHA256 = "" },
		"helperImageUnknown":     func(o *ReplicaLaunchOriginV3) { o.Evidence.HelperSHA256 = "" },
		"appInodeUnknown":        func(o *ReplicaLaunchOriginV3) { o.Evidence.ExeInode = 0 },
		"noUserNS":               func(o *ReplicaLaunchOriginV3) { o.Evidence.HostNamespaces.User = 0 },
		"execMethod":             func(o *ReplicaLaunchOriginV3) { o.Evidence.ExecMethod = "fork-unpinned" },
		"parentIsApp":            func(o *ReplicaLaunchOriginV3) { o.Evidence.ParentProcess = o.Identity.Process },
		"watchdogIsApp":          func(o *ReplicaLaunchOriginV3) { o.Evidence.WatchdogProcess = o.Identity.Process },
		"sameSupervisor":         func(o *ReplicaLaunchOriginV3) { o.Evidence.WatchdogProcess = o.Evidence.ParentProcess },
		"supervisorInAppGroup":   func(o *ReplicaLaunchOriginV3) { o.Evidence.ParentProcess.CgroupID = o.Identity.Process.CgroupID },
		"supervisorBirthMissing": func(o *ReplicaLaunchOriginV3) { o.Evidence.WatchdogProcess.StartBootNS = 0 },
		"supervisorTicksMissing": func(o *ReplicaLaunchOriginV3) { o.Evidence.ParentStartTicks = 0 },
		"watchdogInodeMissing":   func(o *ReplicaLaunchOriginV3) { o.Evidence.WatchdogExeInode = 0 },
		"unbounded": func(o *ReplicaLaunchOriginV3) {
			o.ExpiresAt = o.IssuedAt.Add(MaxReplicaOriginV3Lifetime + time.Nanosecond)
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			o := f.origin.Origin
			mutate(&o)
			if _, e := SignReplicaLaunchOriginV3(o, f.origin.Signer, f.launcherKey); e == nil {
				t.Fatal("unsupported origin assertion signed")
			}
			s := SignedReplicaLaunchOriginV3{Origin: o, Signer: f.origin.Signer}
			raw, e := replicaOriginV3Payload(replicaOriginV3Domain, s)
			if e != nil {
				return
			}
			s.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(f.launcherKey, raw))
			if VerifyReplicaLaunchOriginV3(s, f.launcherKey.Public().(ed25519.PublicKey), f.at) == nil {
				t.Fatal("signature laundered unsupported origin")
			}
		})
	}
	a := f.admission.Admission
	a.Fence.ExpectedRevision = math.MaxUint64
	if _, e := SignReplicaConfinementAdmissionV3(a, f.admission.Signer, f.admissionKey); e == nil {
		t.Fatal("exhausted fence accepted")
	}
}

func TestReplicaOriginV3StrictWireAndDomainIsolation(t *testing.T) {
	f := newReplicaOriginV3Fixture(t)
	raw, _ := json.Marshal(f.origin)
	for name, data := range map[string][]byte{
		"duplicate":       bytes.Replace(raw, []byte(`"signer":"launcher"`), []byte(`"signer":"launcher","signer":"launcher"`), 1),
		"escapedAlias":    bytes.Replace(raw, []byte(`"signer":"launcher"`), []byte(`"signer":"launcher","\u0073igner":"launcher"`), 1),
		"caseAlias":       bytes.Replace(raw, []byte(`"role_epoch":`), []byte(`"ROLE_EPOCH":`), 1),
		"legacyField":     bytes.Replace(raw, []byte(`"identity":{`), []byte(`"identity":{"manifest_hash":"old",`), 1),
		"nullgroups":      bytes.Replace(raw, []byte(`"supplementary_groups":[]`), []byte(`"supplementary_groups":null`), 1),
		"noncanonicalHex": bytes.Replace(raw, []byte(f.origin.Origin.Identity.BindingID), []byte(strings.ToUpper(f.origin.Origin.Identity.BindingID)), 1),
		"tooLarge":        bytes.Repeat([]byte(" "), MaxReplicaOriginV3Bytes+1),
		"trailing":        append(append([]byte{}, raw...), []byte(` {}`)...),
	} {
		t.Run(name, func(t *testing.T) {
			if _, e := DecodeReplicaLaunchOriginV3(data); e == nil {
				t.Fatal("ambiguous origin wire accepted")
			}
		})
	}
	if _, e := DecodeReplicaConfinementAdmissionV3(raw); e == nil {
		t.Fatal("origin decoded as independent approval")
	}
	aRaw, _ := json.Marshal(f.admission)
	if _, e := DecodeReplicaLaunchOriginV3(aRaw); e == nil {
		t.Fatal("approval decoded as origin")
	}
	var legacy SignedConfinementLaunch
	if strictBootstrapJSON(raw, &legacy) == nil {
		t.Fatal("origin downcast to legacy receipt")
	}
	for _, domain := range []string{"xhelix.confinement.launch-signature.v2\x00", replicaAdmissionV3Domain, "xhelix.secret.release-grant.v3\x00"} {
		s := f.origin
		s.Signature = ""
		raw, _ := json.Marshal(s)
		s.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(f.launcherKey, append([]byte(domain), raw...)))
		if VerifyReplicaLaunchOriginV3(s, f.launcherKey.Public().(ed25519.PublicKey), f.at) == nil {
			t.Fatal("foreign purpose signature accepted")
		}
	}
	if VerifyReplicaLaunchOriginV3(f.origin, f.admissionKey.Public().(ed25519.PublicKey), f.at) == nil || VerifyReplicaConfinementAdmissionV3(f.admission, nil, f.at) == nil {
		t.Fatal("wrong/missing provided key accepted")
	}
	if _, e := SignReplicaLaunchOriginV3(f.origin.Origin, f.origin.Signer, nil); e == nil {
		t.Fatal("missing launcher key accepted")
	}
}
