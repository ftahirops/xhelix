//go:build !linux

package ebpf

import "errors"

func statSocketID(path string) (UnixID, bool, error) {
	return UnixID{}, false, errors.New("unix socket identity resolution is Linux-only")
}
