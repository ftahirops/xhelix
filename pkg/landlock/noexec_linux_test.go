//go:build linux

package landlock

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestNoExecMaskDropsOnlyExecute(t *testing.T) {
	for _, abi := range []int{1, 3} {
		ne, rw := noExecAccessFS(abi), rwAccessFS(abi)
		if ne&unix.LANDLOCK_ACCESS_FS_EXECUTE != 0 {
			t.Errorf("abi %d: no-exec mask still grants execute", abi)
		}
		if rw&unix.LANDLOCK_ACCESS_FS_EXECUTE == 0 {
			t.Errorf("abi %d: baseline rw mask lost execute", abi)
		}
		if ne != rw&^uint64(unix.LANDLOCK_ACCESS_FS_EXECUTE) {
			t.Errorf("abi %d: no-exec mask differs from rw beyond execute", abi)
		}
	}
}
