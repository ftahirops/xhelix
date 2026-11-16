//go:build linux && integration

package taskprobe

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDisposableKernelTaskProbe(t *testing.T) {
	if os.Getenv("XHELIX_DISPOSABLE_KERNEL") != "1" {
		t.Skip("kernel attachment requires an explicitly disposable test host")
	}
	path, digest := os.Getenv("XHELIX_TASKPROBE_OBJECT"), os.Getenv("XHELIX_TASKPROBE_SHA256")
	if path == "" || digest == "" {
		t.Fatal("independent compiled object path/hash required")
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	d, err := Open(ctx, Config{ObjectPath: path, ObjectSHA256: digest, BootID: strings.TrimSpace(string(boot))})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	at, err := bootNS()
	if err != nil {
		t.Fatal(err)
	}
	watch, err := d.Arm(ctx, uint32(os.Getpid()), at)
	if err != nil {
		t.Fatal(err)
	}
	defer watch.Close()
	snapshot, err := watch.Sample(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.PID != uint32(os.Getpid()) || snapshot.UID != uint32(os.Getuid()) || snapshot.StartBootNS == 0 || snapshot.CgroupID == 0 || snapshot.EventBootNS <= at {
		t.Fatal("kernel task measurement incomplete")
	}
}
