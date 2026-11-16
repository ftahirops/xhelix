package nativecontrol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"
)

// Artifact loaders require private, daemon/operator-owned regular files and a
// private containing directory. They do not follow symlinks or open FIFOs.
func LoadConfig(path string) (Config, error) {
	raw, err := readPrivateArtifact(path, 256<<10)
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	if err = decodeOne(raw, &cfg); err != nil {
		return Config{}, err
	}
	return copyConfig(cfg)
}
func LoadSessionInspection(path string) (SessionInspection, error) {
	raw, err := readPrivateArtifact(path, maxStateBytes+(1<<20))
	if err != nil {
		return SessionInspection{}, err
	}
	var v SessionInspection
	err = decodeOne(raw, &v)
	return v, err
}
func LoadSessionAuthorization(path string) (SessionAuthorization, error) {
	raw, err := readPrivateArtifact(path, 16<<10)
	if err != nil {
		return SessionAuthorization{}, err
	}
	var v SessionAuthorization
	err = decodeOne(raw, &v)
	return v, err
}
func LoadRecoveryPrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := readPrivateArtifact(path, 4096)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	trimmed := bytes.TrimSpace(raw)
	decoded := make([]byte, base64.StdEncoding.DecodedLen(len(trimmed)))
	n, err := base64.StdEncoding.Decode(decoded, trimmed)
	if err != nil || n != ed25519.PrivateKeySize {
		clear(decoded)
		return nil, fmt.Errorf("base64 Ed25519 private key required")
	}
	decoded = decoded[:n]
	derived := ed25519.NewKeyFromSeed(decoded[:ed25519.SeedSize])
	defer clear(derived)
	if subtle.ConstantTimeCompare(decoded, derived) != 1 {
		clear(decoded)
		return nil, fmt.Errorf("inconsistent Ed25519 private key")
	}
	return ed25519.PrivateKey(decoded), nil
}

func VerifySessionRecovery(cfg Config, a SessionAuthorization) error {
	cfg, err := copyConfig(cfg)
	if err != nil {
		return err
	}
	s := Store{cfg: cfg}
	if a.ResumeBootID != cfg.BootID || !s.verifySession(a, time.Now().UTC()) {
		return fmt.Errorf("untrusted or invalid session recovery approval")
	}
	return nil
}

// ValidateSessionInspection verifies retained signatures and the exact reviewed
// checksum. The inspection file itself still needs an authenticated transfer or
// independent human review; it is not a remote attestation of the source host.
func ValidateSessionInspection(cfg Config, v SessionInspection) error {
	cfg, err := copyConfig(cfg)
	if err != nil {
		return err
	}
	s := Store{cfg: cfg, state: v.State}
	if err = s.validateState(); err != nil {
		return err
	}
	if time.Now().UTC().Before(v.State.CheckedAt) {
		return fmt.Errorf("review clock precedes authority checkpoint")
	}
	if v.Session == nil || !hexString(v.SessionHash, 64) || v.Session.Target != cfg.Target {
		return fmt.Errorf("no reviewed unclean session")
	}
	if v.Session.Version == 0 {
		if *v.Session != (Session{Target: cfg.Target}) || v.SessionHash != sessionHash([]byte("xhelix.native-control.active.v1\n"+cfg.Target+"\n")) {
			return fmt.Errorf("invalid legacy session review")
		}
	} else if v.Session.Version != 1 || !bootID(v.Session.BootID) || !hexString(v.Session.Nonce, 32) || !hexString(v.Session.StartingHash, 64) || v.Session.StartedAt.IsZero() {
		return fmt.Errorf("invalid session review identity")
	} else {
		if time.Now().UTC().Before(v.Session.StartedAt) {
			return fmt.Errorf("review clock precedes session start")
		}
		raw, err := json.Marshal(v.Session)
		if err != nil || sessionHash(raw) != v.SessionHash {
			return fmt.Errorf("session review does not match its hash")
		}
	}
	return nil
}
