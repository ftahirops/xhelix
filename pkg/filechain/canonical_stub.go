//go:build !linux

package filechain

import "errors"

// Non-Linux builds exist only to keep go build green: nothing is ever trusted.
func defaultStat(string) (FileStat, bool) { return FileStat{}, false }

func defaultEvalSymlinks(string) (string, error) { return "", errors.New("unsupported") }

// HostPIDNS is 0 off Linux (no namespace check).
func HostPIDNS() uint64 { return 0 }
