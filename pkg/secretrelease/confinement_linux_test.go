//go:build linux

package secretrelease

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// This fixture exercises the actual bounded read/parser paths on ordinary
// files, not kernel/AppArmor qualification. Only the private kernel helper can
// take fixture roots; the exported constructor requires real fixed kernel roots.
func confinementKernelFiles(t *testing.T) (*appArmorKernel, AppArmorConfinementConfig, map[string]string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root metadata fixture requires euid 0")
	}
	cfg, _, _, _, _ := confinementFixture(t)
	root := t.TempDir()
	paths := map[string]string{}
	roots := make([]int, 0, 3)
	for _, name := range []string{"sys", "security", "profiles"} {
		path := filepath.Join(root, name)
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		fd, err := unix.Open(path, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		roots = append(roots, fd)
		t.Cleanup(func() { unix.Close(fd) })
	}
	contents := map[string]string{"sys/module/apparmor/parameters/enabled": "Y\n", "sys/module/apparmor/parameters/lock_policy": "Y\n", "sys/module/apparmor/parameters/mode": "enforce\n", "security/apparmor/.ns_level": "0\n", "security/apparmor/.stacked": "no\n", "security/apparmor/.ns_stacked": "no\n", "security/apparmor/features/namespaces/mask": "userns_create\n", "profiles/" + cfg.Policies[0].Policy.ProfileDirectory + "/name": cfg.Policies[0].Policy.Profile + "\n", "profiles/" + cfg.Policies[0].Policy.ProfileDirectory + "/mode": "enforce\n", "profiles/" + cfg.Policies[0].Policy.ProfileDirectory + "/sha256": cfg.Policies[0].Policy.KernelSHA256 + "\n"}
	for name, body := range contents {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		paths[name] = path
	}
	return &appArmorKernel{sys: roots[0], security: roots[1], profiles: roots[2]}, cfg, paths
}
func TestConfinementRealReadbackParserDeniesUnknownKernelDimensions(t *testing.T) {
	cases := map[string]string{"sys/module/apparmor/parameters/enabled": "N", "sys/module/apparmor/parameters/lock_policy": "N", "sys/module/apparmor/parameters/mode": "complain", "security/apparmor/.ns_level": "1", "security/apparmor/.stacked": "yes", "security/apparmor/features/namespaces/mask": "", "profiles/xhelix.app-reader.4/name": "other", "profiles/xhelix.app-reader.4/mode": "complain", "profiles/xhelix.app-reader.4/sha256": strings.Repeat("a", 40)}
	for path, bad := range cases {
		t.Run(path, func(t *testing.T) {
			k, cfg, paths := confinementKernelFiles(t)
			if err := k.checkPolicy(cfg.Policies); err != nil {
				t.Fatal("valid fixture denied", err)
			}
			if err := os.WriteFile(paths[path], []byte(bad), 0600); err != nil {
				t.Fatal(err)
			}
			if k.checkPolicy(cfg.Policies) == nil {
				t.Fatal("unsupported kernel evidence accepted")
			}
		})
	}
}
func TestConfinementProtectedReceiptMetadataAndBounds(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root custody fixture requires euid 0")
	}
	for _, mode := range []string{"valid", "symlink", "hardlink", "writable", "fifo", "oversized", "unknown-json", "trailing-json"} {
		t.Run(mode, func(t *testing.T) {
			cfg, k, id, _, _ := confinementFixture(t)
			_ = cfg
			dir := t.TempDir()
			fd, err := openConfinementReceiptDirectory(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fd)
			native := &appArmorKernel{receipts: fd}
			name := "1234-9007199254740995-99.json"
			path := filepath.Join(dir, name)
			raw, _ := json.Marshal(k.launch)
			if mode == "oversized" {
				raw = make([]byte, confinementReceiptBudget+1)
			}
			if mode == "unknown-json" {
				raw = []byte(`{"extra":true}`)
			}
			if mode == "trailing-json" {
				raw = append(raw, []byte(` {}`)...)
			}
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "symlink":
				os.Rename(path, path+".real")
				os.Symlink(path+".real", path)
			case "hardlink":
				os.Link(path, path+".link")
			case "writable":
				os.Chmod(path, 0666)
			case "fifo":
				os.Remove(path)
				if err := unix.Mkfifo(path, 0600); err != nil {
					t.Fatal(err)
				}
			}
			_, err = native.receipt(id.Observation.ProcessRef)
			if mode == "valid" && err != nil {
				t.Fatal(err)
			}
			if mode != "valid" && err == nil {
				t.Fatal("unsafe receipt accepted")
			}
		})
	}
}

// Opt-in performs readback only against independently provisioned, already
// locked policy. It never loads policy, changes namespaces or launches a role.
// Passing this smoke test is not adversarial all-thread/kernel qualification.
func TestAppArmorConfinementQualifiedKernelReadback(t *testing.T) {
	if os.Getenv("XHELIX_DISPOSABLE_KERNEL") != "1" || os.Getenv("XHELIX_CONFINEMENT_KERNEL_TEST") != "1" {
		t.Skip("requires explicitly provisioned disposable confinement kernel")
	}
	path := os.Getenv("XHELIX_CONFINEMENT_CONFIG")
	if path == "" {
		t.Fatal("independently signed confinement config required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > 1<<20 {
		t.Fatal("test config oversized")
	}
	var cfg AppArmorConfinementConfig
	if err = json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	c, err := NewAppArmorConfinement(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err = c.Check(); err != nil {
		t.Fatal(err)
	}
}
