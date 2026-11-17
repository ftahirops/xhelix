package workloadidentity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const maxStateBytes = 16 << 20

func clonePolicy(p Policy) (Policy, error) {
	if p.Version != 1 || len(p.Signers) == 0 || len(p.Signers) > 128 {
		return Policy{}, fmt.Errorf("explicit workload trust policy required")
	}
	out := Policy{Version: 1, Signers: map[string]TrustGrant{}}
	floors, cgroups := 0, 0
	for signer, g := range p.Signers {
		if signer == "" || len(signer) > 128 || len(g.PublicKey) != ed25519.PublicKeySize || len(g.Floors) == 0 {
			return Policy{}, fmt.Errorf("invalid workload signer grant")
		}
		copy := TrustGrant{PublicKey: append(ed25519.PublicKey(nil), g.PublicKey...)}
		for _, f := range g.Floors {
			if f.Scope.validate() != nil || !validBootID(f.BootID) || len(f.CgroupIDs) == 0 {
				return Policy{}, fmt.Errorf("invalid workload floor")
			}
			for _, cg := range f.CgroupIDs {
				if cg == 0 {
					return Policy{}, fmt.Errorf("zero cgroup floor")
				}
			}
			copy.Floors = append(copy.Floors, Floor{Scope: f.Scope, BootID: f.BootID, CgroupIDs: append([]uint64(nil), f.CgroupIDs...)})
			floors++
			cgroups += len(f.CgroupIDs)
		}
		out.Signers[signer] = copy
	}
	if floors > maxScopes || cgroups > 4096 {
		return Policy{}, fmt.Errorf("workload trust policy capacity exceeded")
	}
	return out, nil
}

func LoadPolicy(path string) (Policy, error) {
	f, err := openTrustedPolicy(path)
	if err != nil {
		return Policy{}, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 {
		return Policy{}, fmt.Errorf("workload policy unreadable or exceeds 1 MiB")
	}
	var p Policy
	if err := strictJSON(raw, &p); err != nil {
		return Policy{}, err
	}
	return clonePolicy(p)
}

func strictJSON(raw []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return fmt.Errorf("trailing workload state data")
	}
	return nil
}
func stateHash(s diskState) string {
	s.Hash = ""
	raw, _ := json.Marshal(s)
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

func (r *Registry) load() error {
	if r.replicaCustody != nil {
		raw, err := r.replicaCustody.read()
		if err != nil {
			return err
		}
		if raw == nil {
			return nil
		}
		return r.loadBytes(raw)
	}
	f, err := os.Open(r.cfg.Path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxStateBytes+1))
	if err != nil || len(raw) > maxStateBytes {
		return fmt.Errorf("identity state unreadable or oversized")
	}
	return r.loadBytes(raw)
}

func (r *Registry) loadBytes(raw []byte) error {
	var s diskState
	if err := strictJSON(raw, &s); err != nil {
		return err
	}
	if (s.Version != 1 && s.Version != 2) || s.Revision == 0 || (len(s.Entries) == 0 && len(s.ReplicaModes) == 0 && len(s.PendingAdmissions) == 0) || len(s.Entries) > maxScopes || len(s.PendingAdmissions) > maxScopes || len(s.Owners) > maxOwners || s.Hash != stateHash(s) {
		return fmt.Errorf("invalid identity checkpoint")
	}
	if err := r.validateLegacyReplicaFences(s, raw); err != nil {
		return err
	}
	for key, e := range s.Entries {
		m := e.Signed.Manifest
		if key != m.Scope.key() || e.AppliedBootNS == 0 || verify(e.Signed, r.cfg.Policy, r.cfg.NodeID, e.AppliedAt) != nil || (e.NativeAdmissionTransaction == "") != (e.NativeAdmissionBindingDigest == "") || (e.NativeAdmissionTransaction != "" && e.NativeAdmissionTransaction != NativeAdmissionTransactionID(Hash(e.Signed), e.NativeAdmissionBindingDigest)) {
			return fmt.Errorf("invalid authenticated identity entry")
		}
	}
	for key, p := range s.PendingAdmissions {
		m := p.Signed.Manifest
		if key != m.Scope.key() || m.Action != "bind" || p.PreparedBootNS == 0 || p.PreparedAt.IsZero() || verify(p.Signed, r.cfg.Policy, r.cfg.NodeID, p.PreparedAt) != nil || m.BootID != r.cfg.BootID || p.TransactionID != NativeAdmissionTransactionID(Hash(p.Signed), p.BindingDigest) {
			return fmt.Errorf("invalid prepared native admission")
		}
	}
	seen := map[procKey]bool{}
	ownerScopes := map[procKey]Scope{}
	for _, o := range s.Owners {
		key := procKey{o.BootID, o.PID, o.StartBootNS}
		if !validBootID(o.BootID) || o.PID <= 1 || o.StartBootNS == 0 || o.Scope.validate() != nil || seen[key] {
			return fmt.Errorf("invalid process ownership tombstone")
		}
		if _, ok := s.Entries[o.Scope.key()]; !ok {
			return fmt.Errorf("ownership scope missing")
		}
		seen[key] = true
		ownerScopes[key] = o.Scope
	}
	for _, e := range s.Entries {
		for _, p := range e.Signed.Manifest.Processes {
			m := e.Signed.Manifest
			if m.BootID == r.cfg.BootID && (!seen[procKey{m.BootID, p.PID, p.StartBootNS}] || ownerScopes[procKey{m.BootID, p.PID, p.StartBootNS}] != m.Scope) {
				return fmt.Errorf("active process ownership missing")
			}
		}
	}
	r.state = s
	r.indexOwners()
	for _, e := range s.Entries {
		if e.NativeAdmissionTransaction != "" {
			r.nativeAdmissionIDs.Store(e.NativeAdmissionTransaction, struct{}{})
		}
	}
	return nil
}

func (r *Registry) save(s diskState) error {
	s.Hash = stateHash(s)
	raw, err := json.Marshal(s)
	if err != nil || len(raw) > maxStateBytes {
		return fmt.Errorf("identity checkpoint capacity exceeded")
	}
	if r.replicaCustody != nil {
		return r.replicaCustody.write(raw, s.Version == 2)
	}
	f, err := os.CreateTemp(filepath.Dir(r.cfg.Path), ".workload-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = f.Write(raw); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), r.cfg.Path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(r.cfg.Path))
	if err != nil {
		return fmt.Errorf("identity checkpoint rename committed; directory unavailable: %w", err)
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("identity checkpoint rename committed; durability uncertain: %w", err)
	}
	return nil
}
