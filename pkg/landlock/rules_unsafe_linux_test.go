//go:build linux

package landlock

import "unsafe"

func unsafePointer(p *rulesetAttr) unsafe.Pointer { return unsafe.Pointer(p) }
func unsafeSizeof(a rulesetAttr) uintptr          { return unsafe.Sizeof(a) }
