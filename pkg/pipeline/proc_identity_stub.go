//go:build !linux

package pipeline

func procCgroupID(pid uint32) (uint64, bool) { return 0, false }
