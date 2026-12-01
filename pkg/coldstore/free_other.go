//go:build !linux

package coldstore

import "errors"

// freeBytes is unavailable off Linux; the caller treats that as "not low".
func freeBytes(string) (int64, error) {
	return 0, errors.New("free space unavailable on this platform")
}
