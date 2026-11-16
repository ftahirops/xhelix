package credbroker

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// SealedFile contains readable metadata and base64 ciphertext. Version 2 binds
// every metadata field to ciphertext with AES-GCM associated data. Metadata
// edits require re-sealing. Parsed metadata remains untrusted until Unseal.
// Version 1 is accepted for explicit operator recovery only.
type SealedFile struct {
	Meta       Meta
	Ciphertext []byte
}

const sealHeader = "xhelix-sealed-v2"
const legacySealHeader = "xhelix-sealed-v1"
const MaxSealedBytes = 8 << 20
const sealSeparator = "---"

// Write serialises the SealedFile to path with mode 0600.
// Atomic write via tmp+rename so a crash mid-write doesn't leave
// a corrupted credential file.
func (sf *SealedFile) Write(path string) error {
	if sf == nil || (sf.Meta.Version != 1 && sf.Meta.Version != 2) || len(sf.Ciphertext) > MaxSecretPlaintext+64 {
		return fmt.Errorf("bounded versioned sealed file required")
	}
	metaJSON, err := json.MarshalIndent(sf.Meta, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal meta: %w", err)
	}
	if len(metaJSON) > 16<<10 {
		return fmt.Errorf("sealed metadata exceeds budget")
	}
	var buf bytes.Buffer
	if sf.Meta.Version == 1 {
		buf.WriteString(legacySealHeader)
	} else {
		buf.WriteString(sealHeader)
	}
	buf.WriteByte('\n')
	buf.Write(metaJSON)
	buf.WriteByte('\n')
	buf.WriteString(sealSeparator)
	buf.WriteByte('\n')
	buf.WriteString(base64.StdEncoding.EncodeToString(sf.Ciphertext))
	buf.WriteByte('\n')

	// Ensure parent dir exists with reasonable perms (0700 — sealed
	// files alongside it should be unreadable to non-owners).
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("mkdir: %w", err)
	}
	if err := protectedParent(path); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".sealed-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return syncCredentialDir(filepath.Dir(path))
}

// ReadSealed parses a sealed file at path.
func ReadSealed(path string) (*SealedFile, error) {
	data, err := readSealedBytes(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return ParseSealed(data)
}

// ParseSealed parses sealed-file bytes. Exposed so callers can feed
// a buffer from any source (FUSE, memory, network).
func ParseSealed(data []byte) (*SealedFile, error) {
	if len(data) > MaxSealedBytes {
		return nil, fmt.Errorf("sealed file exceeds size budget")
	}
	// Header: first line.
	lines := bytes.SplitN(data, []byte("\n"), 2)
	if len(lines) < 2 {
		return nil, errors.New("sealed file: missing header")
	}
	if !bytes.Equal(lines[0], []byte(sealHeader)) && !bytes.Equal(lines[0], []byte(legacySealHeader)) {
		return nil, fmt.Errorf("sealed file: unexpected header %q (want %q)",
			lines[0], sealHeader)
	}
	rest := lines[1]
	// Find separator "---" on its own line.
	sep := []byte("\n" + sealSeparator + "\n")
	idx := bytes.Index(rest, sep)
	if idx < 0 {
		return nil, errors.New("sealed file: missing separator")
	}
	metaJSON := rest[:idx]
	body := rest[idx+len(sep):]

	var meta Meta
	if len(metaJSON) > 16<<10 {
		return nil, fmt.Errorf("sealed metadata exceeds budget")
	}
	dec := json.NewDecoder(bytes.NewReader(metaJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&meta); err != nil {
		return nil, fmt.Errorf("sealed file: parse metadata: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("sealed metadata has trailing data")
	}
	if (bytes.Equal(lines[0], []byte(sealHeader)) && meta.Version != 2) || (bytes.Equal(lines[0], []byte(legacySealHeader)) && meta.Version != 1) {
		return nil, fmt.Errorf("sealed header/metadata version mismatch")
	}
	// Strip trailing whitespace/newline from base64.
	body = bytes.TrimSpace(body)
	ct, err := base64.StdEncoding.DecodeString(string(body))
	if err != nil {
		return nil, fmt.Errorf("sealed file: decode ciphertext: %w", err)
	}
	return &SealedFile{Meta: meta, Ciphertext: ct}, nil
}
