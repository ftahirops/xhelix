//go:build linux

package baseline

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func appendRateRegistry(path string, line []byte) (int, error) {
	_, statErr := os.Lstat(path)
	created := os.IsNotExist(statErr)
	if statErr != nil && !created {
		return 0, statErr
	}
	f, err := databaseVolumeFile(path, unix.O_WRONLY|unix.O_APPEND|unix.O_CREAT)
	if err != nil {
		return 0, err
	}
	n, writeErr := f.Write(line)
	if writeErr == nil && n != len(line) {
		writeErr = io.ErrShortWrite
	}
	if writeErr == nil {
		writeErr = f.Sync()
	}
	closeErr := f.Close()
	if writeErr != nil {
		if n == len(line) {
			return n, fmt.Errorf("%w: %v", errRateRegistryCommitAmbiguous, writeErr)
		}
		return n, writeErr
	}
	if closeErr != nil {
		return n, fmt.Errorf("%w: %v", errRateRegistryCommitAmbiguous, closeErr)
	}
	if created {
		if err := syncCheckpointDir(filepath.Dir(path)); err != nil {
			return n, fmt.Errorf("%w: sync rate registry directory: %v", errRateRegistryCommitAmbiguous, err)
		}
	}
	return n, nil
}
