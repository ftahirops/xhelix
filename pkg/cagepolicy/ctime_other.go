//go:build !linux

package cagepolicy

import "io/fs"

func ctimeOf(fs.FileInfo) int64 { return 0 }
