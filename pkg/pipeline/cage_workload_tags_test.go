package pipeline

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

func TestClassifyUnixSocket(t *testing.T) {
	for _, c := range []struct {
		path string
		kind string
		high bool
	}{
		{"/var/run/docker.sock", "docker", true},
		{"/run/docker.sock", "docker", true},
		{"/run//docker.sock", "docker", true},
		{"/run/../run/docker.sock", "docker", true},
		{"/run/user/1000/docker.sock", "docker", true}, // rootless docker
		{"/run/podman/podman.sock", "docker", true},
		{"/run/containerd/containerd.sock", "containerd", true},
		{"/var/run/containerd/containerd.sock", "containerd", true},
		{"/run/crio/crio.sock", "containerd", true},
		{"/run/dbus/system_bus_socket", "dbus", true},
		{"/var/run/dbus/system_bus_socket", "dbus", true},
		{"/run/systemd/private", "systemd", true},
		{"/run/user/1000/systemd/private", "systemd", true},
		{"@/org/freedesktop/systemd1/private", "systemd", true},
		{"/tmp/ssh-AbCd1234/agent.4321", "ssh_agent", true},
		{"/run/user/1000/keyring/ssh", "ssh_agent", true},
		{"/run/snapd.socket", "snapd", true},
		{"/var/snap/lxd/common/lxd/unix.socket", "lxd", true},
		{"/run/mysqld/mysqld.sock", "", false},
		{"/run/php/php8.3-fpm.sock", "", false},
		{"/tmp/agent.sock", "", false}, // not under ssh-*
		{"@some-abstract", "", false},
		{"", "", false},
	} {
		kind, high := ClassifyUnixSocket(c.path)
		if kind != c.kind || high != c.high {
			t.Errorf("%q: got (%q,%v), want (%q,%v)", c.path, kind, high, c.kind, c.high)
		}
	}
}

func TestEnrichCageWorkload(t *testing.T) {
	old := procCgroupPath
	defer func() { procCgroupPath = old }()
	procCgroupPath = func(pid uint64) (string, bool) {
		switch pid {
		case 10:
			return "/xhelix.slice/xhelix-app1.slice/app1.service", true
		case 11:
			return "/system.slice/cron.service", true
		}
		return "", false // 12: exited
	}
	p := &Pipeline{CageWorkloads: &CageWorkloadResolver{
		ByCgroupPath: func(path string) (string, bool) {
			return "app1", strings.HasPrefix(path, "/xhelix.slice/xhelix-app1.slice/")
		},
		UnixAllowed: func(w, sock string) bool { return w == "app1" && sock == "/run/app1/own.sock" },
	}}
	connect := func(pid uint32, uid uint32, sock string) model.Event {
		ev := model.NewEvent("ebpf.unix", model.SeverityInfo)
		ev.PID, ev.UID = pid, uid
		ev.Tags["unix_connect"], ev.Tags["unix_path"] = "true", sock
		ev.Tags["unix_risk"], ev.Tags["cage_workload"] = "high", "forged" // must be discarded
		return ev
	}
	for _, c := range []struct {
		name      string
		ev        model.Event
		workload  string
		risk, knd string
	}{
		{"docker.sock from a workload", connect(10, 1001, "/var/run/docker.sock"), "app1", "high", "docker"},
		{"unrelated socket from a workload", connect(10, 1001, "/tmp/evil.sock"), "app1", "unlisted", ""},
		{"system socket is allowed", connect(10, 1001, "/dev/log"), "app1", "", ""},
		{"the workload's own socket is allowed", connect(10, 1001, "/run/app1/own.sock"), "app1", "", ""},
		{"another process, not a workload", connect(11, 1001, "/run/docker.sock"), "", "", ""},
		{"process already gone", connect(12, 1001, "/run/docker.sock"), "", "", ""},
	} {
		ev := c.ev
		p.enrichCageWorkload(&ev)
		if ev.Tags["cage_workload"] != c.workload || ev.Tags["unix_risk"] != c.risk || ev.Tags["unix_risk_kind"] != c.knd {
			t.Errorf("%s: tags = %v, want workload=%q risk=%q kind=%q", c.name, ev.Tags, c.workload, c.risk, c.knd)
		}
	}
	// a uid-0 event is tagged with its workload, a uid-1001 non-unix event is not looked up at all
	root := model.NewEvent("ebpf.spawn", model.SeverityInfo)
	root.PID, root.UID = 10, 0
	root.Tags["cage_workload"] = "forged"
	p.enrichCageWorkload(&root)
	if root.Tags["cage_workload"] != "app1" {
		t.Errorf("root process not tagged: %v", root.Tags)
	}
	user := model.NewEvent("ebpf.spawn", model.SeverityInfo)
	user.PID, user.UID = 10, 1001
	user.Tags["cage_workload"] = "forged"
	p.enrichCageWorkload(&user)
	if _, ok := user.Tags["cage_workload"]; ok {
		t.Errorf("a forged tag survived: %v", user.Tags)
	}
}

// A symlink that points at docker.sock must not hide it.
func TestEnrichResolvesSymlinkedSocket(t *testing.T) {
	old := procCgroupPath
	defer func() { procCgroupPath = old }()
	procCgroupPath = func(uint64) (string, bool) { return "/xhelix.slice/xhelix-app1.slice/x", true }
	dir := t.TempDir()
	target := filepath.Join(dir, "docker.sock")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "innocent.sock")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	p := &Pipeline{CageWorkloads: &CageWorkloadResolver{ByCgroupPath: func(string) (string, bool) { return "app1", true }}}
	ev := model.NewEvent("ebpf.unix", model.SeverityInfo)
	ev.PID, ev.UID = 10, 1001
	ev.Tags["unix_connect"], ev.Tags["unix_path"] = "true", link
	p.enrichCageWorkload(&ev)
	if ev.Tags["unix_risk"] != "high" || ev.Tags["unix_risk_kind"] != "docker" {
		t.Errorf("symlink to docker.sock: %v", ev.Tags)
	}
}

// A short-lived client connects and exits before the daemon reads /proc: the
// kernel record carries the cage slice id, so the workload is still known.
func TestEnrichCageWorkloadUnixResolvesBySliceWhenProcessGone(t *testing.T) {
	old := procCgroupPath
	defer func() { procCgroupPath = old }()
	procCgroupPath = func(uint64) (string, bool) { return "", false }
	p := &Pipeline{CageWorkloads: &CageWorkloadResolver{
		ByCgroupPath: func(string) (string, bool) { return "", false },
		BySliceID: func(id uint64) (string, bool) {
			if id == 777 {
				return "app1", true
			}
			return "", false
		},
	}}
	ev := model.NewEvent("ebpf.unix", model.SeverityInfo)
	ev.PID, ev.UID = 99, 1001
	ev.Tags["unix_connect"], ev.Tags["unix_path"], ev.Tags["src_slice_id"] = "true", "/run/relay/relay.sock", "777"
	p.enrichCageWorkload(&ev)
	if ev.Tags["cage_workload"] != "app1" || ev.Tags["unix_risk"] != "unlisted" {
		t.Fatalf("tags=%v", ev.Tags)
	}
	ev2 := model.NewEvent("ebpf.unix", model.SeverityInfo)
	ev2.PID = 99
	ev2.Tags["unix_connect"], ev2.Tags["unix_path"], ev2.Tags["src_slice_id"] = "true", "/run/relay/relay.sock", "778"
	p.enrichCageWorkload(&ev2)
	if ev2.Tags["cage_workload"] != "" {
		t.Fatalf("unknown slice tagged: %v", ev2.Tags)
	}
}
