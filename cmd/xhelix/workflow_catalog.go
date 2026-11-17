package main

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/xhelix/xhelix/pkg/baseline"
)

const maxWorkflowCatalogFileSize = 4 << 20

// loadWorkflowCatalog only trusts an administrator-owned, non-writable regular
// file and verifies it using the catalog-specific trust root.
func loadWorkflowCatalog(path string, keys map[string]ed25519.PublicKey, target string) (*baseline.SignedWorkflowCatalog, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maxWorkflowCatalogFileSize || stat.Uid != 0 || info.Mode().Perm()&0022 != 0 {
		return nil, fmt.Errorf("workflow catalog must be a root-owned, non-writable regular file within the size limit")
	}
	dec := json.NewDecoder(io.LimitReader(f, maxWorkflowCatalogFileSize+1))
	dec.DisallowUnknownFields()
	var catalog baseline.SignedWorkflowCatalog
	if err := dec.Decode(&catalog); err != nil {
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("workflow catalog has trailing data")
	}
	if err := baseline.VerifyWorkflowCatalog(catalog, keys, target); err != nil {
		return nil, err
	}
	return &catalog, nil
}
