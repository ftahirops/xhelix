package baseline

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

var ErrCheckpointAmbiguous = errors.New("checkpoint was renamed but directory durability is unconfirmed; reload and verify committed state")

// replaceDurable publishes a complete local checkpoint. If rename succeeds but
// directory synchronization fails, callers must treat the result as ambiguous
// and block admission instead of assuming the old file is still authoritative.
func replaceDurable(path string, raw []byte) error {
	return replaceDurableWithSync(path, raw, syncCheckpointDir)
}

func replaceDurableWithSync(path string, raw []byte, syncDir func(string) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".behavior-state-*")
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
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("%w: %v", ErrCheckpointAmbiguous, err)
	}
	return nil
}

func syncCheckpointDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (s *Scorer) replaceCheckpoint(path string, raw []byte) error {
	if s.checkpointWriter != nil {
		return s.checkpointWriter(path, raw)
	}
	return replaceDurable(path, raw)
}
