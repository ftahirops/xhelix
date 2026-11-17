package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/xhelix/xhelix/pkg/workloadidentity"
	"golang.org/x/sys/unix"
)

const (
	nativeEgressAdmissionStoreVersion = 1
	maxNativeEgressAdmissions         = 4096
	maxNativeEgressAdmissionStoreSize = 24 << 20
)

type nativeEgressAdmissionCheckpoint struct {
	Version    int                     `json:"version"`
	BootID     string                  `json:"boot_id"`
	Admissions []nativeEgressAdmission `json:"admissions"`
	SHA256     string                  `json:"sha256"`
}

type nativeEgressAdmissionCheckpointBody struct {
	Version    int                     `json:"version"`
	BootID     string                  `json:"boot_id"`
	Admissions []nativeEgressAdmission `json:"admissions"`
}

func (r *nativeReleaseRuntime) openEgressAdmissionLedger(path, bootID string) error {
	if r == nil || path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || !validNativeEgressBootID(bootID) {
		return errors.New("native egress admission ledger requires an absolute path and current boot ID")
	}
	if err := secureNativeEgressLedgerDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if errors.Is(err, unix.ENOENT) {
		r.egressAdmissionPath, r.egressBootID = path, bootID
		r.egressAdmissions = make(map[uint64]nativeEgressAdmission)
		return nil
	}
	if err != nil {
		return fmt.Errorf("open native egress admission ledger: %w", err)
	}
	f := os.NewFile(uintptr(fd), "native-egress-admissions")
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() <= 0 || info.Size() > maxNativeEgressAdmissionStoreSize {
		return errors.New("native egress admission ledger has unsafe type, permissions, or size")
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		return errors.New("native egress admission ledger has unexpected owner or link count")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxNativeEgressAdmissionStoreSize+1))
	if err != nil {
		return err
	}
	if len(data) > maxNativeEgressAdmissionStoreSize {
		return errors.New("native egress admission ledger exceeds size limit")
	}
	var checkpoint nativeEgressAdmissionCheckpoint
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&checkpoint); err != nil {
		return fmt.Errorf("decode native egress admission ledger: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("native egress admission ledger has trailing data")
	}
	canonicalCheckpoint, err := json.Marshal(checkpoint)
	if err != nil {
		return err
	}
	canonicalCheckpoint = append(canonicalCheckpoint, '\n')
	if !bytes.Equal(data, canonicalCheckpoint) {
		return errors.New("native egress admission ledger is not canonically encoded")
	}
	if checkpoint.Version != nativeEgressAdmissionStoreVersion || checkpoint.BootID == "" || len(checkpoint.Admissions) > maxNativeEgressAdmissions {
		return errors.New("native egress admission ledger version or cardinality invalid")
	}
	body := nativeEgressAdmissionCheckpointBody{Version: checkpoint.Version, BootID: checkpoint.BootID, Admissions: checkpoint.Admissions}
	canonical, err := json.Marshal(body)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(canonical)
	if checkpoint.SHA256 != hex.EncodeToString(digest[:]) {
		return errors.New("native egress admission ledger checksum mismatch")
	}
	if !validNativeEgressBootID(checkpoint.BootID) {
		return errors.New("native egress admission ledger has invalid boot ID")
	}
	if checkpoint.BootID != bootID {
		for _, admission := range checkpoint.Admissions {
			if err := validateNativeEgressAdmission(admission, checkpoint.BootID); err != nil {
				return err
			}
		}
		// Cgroup IDs and BPF objects are boot-scoped. Old records cannot
		// authorize any current-boot removal or admission.
		r.egressAdmissionPath, r.egressBootID = path, bootID
		r.egressAdmissions = make(map[uint64]nativeEgressAdmission)
		return r.persistEgressAdmissionsLocked()
	}
	admissions := make(map[uint64]nativeEgressAdmission, len(checkpoint.Admissions))
	for _, admission := range checkpoint.Admissions {
		if err := validateNativeEgressAdmission(admission, bootID); err != nil {
			return err
		}
		id := admission.Receipt.CGroupID
		if _, exists := admissions[id]; exists {
			return errors.New("native egress admission ledger repeats a cgroup")
		}
		admissions[id] = admission
	}
	r.egressAdmissionPath, r.egressBootID = path, bootID
	r.egressAdmissions = admissions
	return nil
}

func (r *nativeReleaseRuntime) persistEgressAdmissionsLocked() error {
	if r == nil || r.egressAdmissionPath == "" || len(r.egressAdmissions) > maxNativeEgressAdmissions {
		return errors.New("native egress admission ledger unavailable or over capacity")
	}
	ids := make([]uint64, 0, len(r.egressAdmissions))
	for id, admission := range r.egressAdmissions {
		if id != admission.Receipt.CGroupID {
			return errors.New("native egress admission cgroup index mismatch")
		}
		if err := validateNativeEgressAdmission(admission, r.egressBootID); err != nil {
			return err
		}
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	entries := make([]nativeEgressAdmission, 0, len(ids))
	for _, id := range ids {
		entries = append(entries, r.egressAdmissions[id])
	}
	body := nativeEgressAdmissionCheckpointBody{Version: nativeEgressAdmissionStoreVersion, BootID: r.egressBootID, Admissions: entries}
	canonical, err := json.Marshal(body)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(canonical)
	checkpoint := nativeEgressAdmissionCheckpoint{Version: body.Version, BootID: body.BootID, Admissions: entries, SHA256: hex.EncodeToString(digest[:])}
	data, err := json.Marshal(checkpoint)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if len(data) > maxNativeEgressAdmissionStoreSize {
		return errors.New("native egress admission ledger exceeds size limit")
	}
	dir := filepath.Dir(r.egressAdmissionPath)
	if err := secureNativeEgressLedgerDirectory(dir); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".native-egress-admissions-*.tmp")
	if err != nil {
		return fmt.Errorf("create native egress admission checkpoint: %w", err)
	}
	temp := f.Name()
	defer os.Remove(temp)
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(temp, r.egressAdmissionPath); err != nil {
		return fmt.Errorf("replace native egress admission checkpoint: %w", err)
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("sync native egress admission directory: %w", err)
	}
	return nil
}

func validateNativeEgressAdmission(admission nativeEgressAdmission, bootID string) error {
	r := admission.Receipt
	if !r.Verified() || admission.Scope.Organization == "" || admission.Scope.Tenant == "" || admission.Scope.Application == "" || admission.Scope.DeploymentDigest == "" || admission.Scope.Generation == 0 || admission.Scope.Role == "" || admission.Releasing && admission.Retired || admission.BootID != bootID {
		return errors.New("native egress admission ledger contains an invalid receipt or scope")
	}
	if admission.ManifestHash == "" {
		if admission.Process != (workloadidentity.ProcessRef{}) {
			return errors.New("native egress admission has process identity without manifest binding")
		}
	} else if !validNativeEgressSHA256(admission.ManifestHash) || admission.Process.PID == 0 || admission.Process.StartBootNS == 0 || admission.Process.CgroupID != r.CGroupID {
		return errors.New("native egress admission has invalid manifest/process binding")
	}
	return nil
}

func validNativeEgressSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func secureNativeEgressLedgerDirectory(dir string) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return errors.New("native egress admission ledger directory must be absolute and clean")
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	if real != dir {
		return errors.New("native egress admission ledger path contains a symlink")
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || st.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0022 != 0 {
		return errors.New("native egress admission ledger directory has unsafe ownership or permissions")
	}
	return nil
}

func validNativeEgressBootID(id string) bool {
	if len(id) != 36 || strings.Count(id, "-") != 4 {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c == '-') {
			return false
		}
	}
	return true
}
