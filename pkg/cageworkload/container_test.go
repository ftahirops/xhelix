package cageworkload

import (
	"errors"
	"strings"
	"testing"
)

func ctr(name, user string) Workload {
	return Workload{Name: name, Kind: KindContainer, User: user}
}

func TestContainerValidate(t *testing.T) {
	good := []string{"1000:1000", "10001:10001", "65534:65534"}
	for _, u := range good {
		if err := ctr("web", u).Validate(); err != nil {
			t.Errorf("user %q refused: %v", u, err)
		}
	}
	// root in any spelling, a missing group (docker would default it to 0), names
	// (the image's passwd decides what they mean) and junk are all refused.
	bad := []string{"", "root", "0", "0:0", "1000", "1000:0", "0:1000", "00:1000", "1000:1000:1", "web", "-1:1000",
		"1000:1000\n", " 1000:1000", "4294967295:1000", "99999999999:1000", "+1000:1000", "0x10:1000"}
	for _, u := range bad {
		if err := ctr("web", u).Validate(); err == nil {
			t.Errorf("user %q accepted", u)
		}
	}
	if err := (Workload{Name: "web", Kind: KindContainer, User: "1000:1000", Unit: "a.service"}).Validate(); err == nil {
		t.Error("a container workload with a unit was accepted")
	}
	for _, n := range []string{"", "a-b", "A", "web.1", "../x", strings.Repeat("a", 49)} {
		if err := ctr(n, "1000:1000").Validate(); err == nil {
			t.Errorf("name %q accepted", n)
		}
	}
	// the other kinds must not take a container-style user
	if err := (Workload{Name: "x", Kind: KindSystemd, Unit: "x.service", User: "1000:1000"}).Validate(); err == nil {
		t.Error("systemd workload with user accepted")
	}
}

func okArgs(t *testing.T, w Workload, in ...string) []string {
	t.Helper()
	got, err := ContainerRunArgs(w, ContainerOpts{}, in)
	if err != nil {
		t.Fatalf("%q refused: %v", in, err)
	}
	return got
}

func TestContainerRunArgsHardened(t *testing.T) {
	w := ctr("web", "1000:1000")
	got := okArgs(t, w, "--rm", "-p", "127.0.0.1:8080:80", "-e", "A=b", "nginx:1.27", "nginx", "-g", "daemon off;")
	want := []string{"docker", "run", "--name", "web", "--cgroup-parent=xhelix-web.slice", "--user", "1000:1000",
		"--cap-drop=ALL", "--security-opt", "no-new-privileges", "--read-only", "--pids-limit", "512",
		"--rm", "-p", "127.0.0.1:8080:80", "-e", "A=b", "nginx:1.27", "nginx", "-g", "daemon off;"}
	if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("argv\n got %q\nwant %q", got, want)
	}
	// podman builds the same line
	p, err := ContainerRunArgs(w, ContainerOpts{Engine: "podman"}, []string{"alpine"})
	if err != nil || p[0] != "podman" {
		t.Fatalf("podman: %v %q", err, p)
	}
	if _, err := ContainerRunArgs(w, ContainerOpts{Engine: "rkt"}, []string{"alpine"}); err == nil {
		t.Error("unknown engine accepted")
	}
	// a pids-limit override is allowed only as a positive bound
	g := okArgs(t, w, "--pids-limit", "64", "alpine")
	if !strings.Contains(strings.Join(g, " "), "--pids-limit 64") {
		t.Errorf("override lost: %q", g)
	}
	// command args after the image are the container's, not docker's: flags there pass through
	g = okArgs(t, w, "alpine", "--privileged", "--user", "0")
	if g[len(g)-3] != "--privileged" || g[len(g)-4] != "alpine" {
		t.Errorf("container command altered: %q", g)
	}
}

func TestContainerRunArgsRefusals(t *testing.T) {
	w := ctr("web", "1000:1000")
	cases := map[string][]string{
		"privileged":              {"--privileged", "alpine"},
		"privileged=false":        {"--privileged=false", "alpine"},
		"cap-add":                 {"--cap-add", "NET_ADMIN", "alpine"},
		"cap-add=":                {"--cap-add=SYS_ADMIN", "alpine"},
		"network host":            {"--network", "host", "alpine"},
		"network=host":            {"--network=host", "alpine"},
		"net host":                {"--net", "host", "alpine"},
		"network container":       {"--network", "container:other", "alpine"},
		"network empty":           {"--network", "", "alpine"},
		"pid host":                {"--pid", "host", "alpine"},
		"pid=host":                {"--pid=host", "alpine"},
		"ipc host":                {"--ipc", "host", "alpine"},
		"ipc=host":                {"--ipc=host", "alpine"},
		"userns host":             {"--userns", "host", "alpine"},
		"uts host":                {"--uts", "host", "alpine"},
		"cgroupns host":           {"--cgroupns", "host", "alpine"},
		"cgroup-parent":           {"--cgroup-parent", "other.slice", "alpine"},
		"cgroup-parent=":          {"--cgroup-parent=/", "alpine"},
		"device":                  {"--device", "/dev/sda", "alpine"},
		"device=":                 {"--device=/dev/mem", "alpine"},
		"security-opt":            {"--security-opt", "seccomp=unconfined", "alpine"},
		"security-opt apparmor":   {"--security-opt=apparmor=unconfined", "alpine"},
		"user root":               {"--user", "root", "alpine"},
		"user 0":                  {"--user=0", "alpine"},
		"-u 0":                    {"-u", "0", "alpine"},
		"-u0":                     {"-u0", "alpine"},
		"group-add":               {"--group-add", "docker", "alpine"},
		"name override":           {"--name", "x", "alpine"},
		"restart bypasses gate":   {"--restart", "always", "alpine"},
		"volumes-from":            {"--volumes-from", "other", "alpine"},
		"read-only override":      {"--read-only=false", "alpine"},
		"cap-drop override":       {"--cap-drop", "NONE", "alpine"},
		"sysctl":                  {"--sysctl", "kernel.x=1", "alpine"},
		"runtime":                 {"--runtime", "x", "alpine"},
		"unknown flag":            {"--frobnicate", "alpine"},
		"unknown short":           {"-z", "alpine"},
		"attached short value":    {"-eFOO=bar", "alpine"},
		"cluster with value flag": {"-iv", "/data:/d", "alpine"},
		"bare dashes":             {"--", "alpine"},
		"missing value":           {"-e"},
		"missing value long":      {"--network"},
		"no image":                {"--rm"},
		"nothing":                 {},
		"image looks like flag":   {"--rm", "-alpine"},
		"image with space":        {"alpine --privileged"},
		"image with newline":      {"alpine\n"},
		"empty image":             {""},
		"nul in arg":              {"alpine", "a\x00b"},
		"env newline":             {"-e", "A=b\nc", "alpine"},
		"pids-limit zero":         {"--pids-limit", "0", "alpine"},
		"pids-limit unlimited":    {"--pids-limit=-1", "alpine"},
		"pids-limit junk":         {"--pids-limit", "lots", "alpine"},
		"bool with value":         {"--rm=false", "alpine"},
		"publish junk":            {"-p", "80;rm", "alpine"},
		"mount unknown key":       {"--mount", "type=bind,source=/srv/a,target=/a,bogus=1", "alpine"},
		"mount type image":        {"--mount", "type=image,source=x,target=/a", "alpine"},
		"mount no type":           {"--mount", "source=/srv/a,target=/a", "alpine"},
		"mount propagation":       {"--mount", "type=bind,source=/srv/a,target=/a,bind-propagation=rshared", "alpine"},
		"mount bind etc":          {"--mount", "type=bind,source=/etc,target=/h", "alpine"},
		"mount bind sock":         {"--mount=type=bind,src=/var/run/docker.sock,dst=/d.sock", "alpine"},
		"mount csv quoting":       {"--mount", `type=bind,"source=/srv/a,target=/a",target=/b`, "alpine"},
		"volume-driver":           {"--volume-driver", "local", "alpine"},
		"volume bad opt":          {"-v", "/srv/a:/a:shared", "alpine"},
		"volume relative":         {"-v", "./a:/a", "alpine"},
		"volume dest relative":    {"-v", "/srv/a:a", "alpine"},
		"volume four parts":       {"-v", "/srv/a:/a:ro:x", "alpine"},
		"volume empty":            {"-v", "", "alpine"},
		"tmpfs dest relative":     {"--tmpfs", "tmp", "alpine"},
		"volume named bad":        {"-v", "Bad/Name:/a", "alpine"},
	}
	for _, src := range []string{"/", "/etc", "/etc/", "/etc/shadow", "/proc", "/proc/1/root", "/sys", "/sys/fs/cgroup", "/dev", "/root",
		"/run", "/run/docker.sock", "/var/run/docker.sock", "/var/run", "/var", "/var/lib", "/var/lib/docker", "/var/lib/xhelix",
		"/var/log/xhelix", "/srv/../etc", "/srv//../etc", "/etc/xhelix", "/run/containerd/containerd.sock", "/srv/podman.sock", "/boot"} {
		cases["bind "+src] = []string{"-v", src + ":/mnt", "alpine"}
		cases["mount bind "+src] = []string{"--mount", "type=bind,source=" + src + ",target=/mnt", "alpine"}
		cases["volume= "+src] = []string{"--volume=" + src + ":/mnt:ro", "alpine"}
	}
	for name, in := range cases {
		got, err := ContainerRunArgs(w, ContainerOpts{}, in)
		if err == nil {
			t.Errorf("%s: %q accepted as %q", name, in, got)
		}
	}
	// a path that resolves (symlink) into a forbidden tree is refused too
	res := func(p string) (string, error) {
		if p == "/srv/link" {
			return "/etc", nil
		}
		return p, nil
	}
	if _, err := ContainerRunArgs(w, ContainerOpts{Resolve: res}, []string{"-v", "/srv/link:/m", "alpine"}); err == nil {
		t.Error("symlink to /etc accepted")
	}
	// an unresolvable source fails closed
	bad := func(string) (string, error) { return "", errors.New("no such file") }
	if _, err := ContainerRunArgs(w, ContainerOpts{Resolve: bad}, []string{"-v", "/srv/nope:/m", "alpine"}); err == nil {
		t.Error("unresolvable bind source accepted")
	}
	// a non-container workload and a root user never build
	if _, err := ContainerRunArgs(Workload{Name: "x", Kind: KindLauncher, User: "bob"}, ContainerOpts{}, []string{"alpine"}); err == nil {
		t.Error("launcher workload built a container command")
	}
	if _, err := ContainerRunArgs(ctr("web", "0:0"), ContainerOpts{}, []string{"alpine"}); err == nil {
		t.Error("root workload built a container command")
	}
}

func TestContainerRunArgsAllowed(t *testing.T) {
	w := ctr("web", "1000:1000")
	for _, in := range [][]string{
		{"-v", "/srv/app/data:/data", "alpine"},
		{"-v", "/srv/app:/app:ro", "alpine"},
		{"--volume=/srv/etcetera:/x", "alpine"}, // prefix of /etc as a string only
		{"-v", "/srv/data:/d:ro,z", "alpine"},
		{"-v", "pgdata:/var/lib/postgresql/data", "alpine"},
		{"-v", "/data", "alpine"},
		{"--mount", "type=bind,source=/srv/a,target=/a,readonly", "alpine"},
		{"--mount", "type=volume,source=vol1,target=/v", "alpine"},
		{"--mount", "type=tmpfs,target=/t", "alpine"},
		{"--tmpfs", "/tmp:rw,size=64m", "alpine"},
		{"--network", "none", "alpine"},
		{"--network=bridge", "alpine"},
		{"--network", "appnet", "alpine"},
		{"-dit", "alpine"},
		{"-d", "-i", "-t", "--init", "--rm", "alpine"},
		{"--memory", "256m", "--cpus", "1.5", "-w", "/app", "--entrypoint", "/bin/app", "--hostname", "h1", "-l", "a=b", "alpine"},
		{"registry.example.com:5000/team/app@sha256:" + strings.Repeat("a", 64)},
		{"ghcr.io/org/app:v1.2.3-rc.1", "arg1"},
	} {
		if _, err := ContainerRunArgs(w, ContainerOpts{}, in); err != nil {
			t.Errorf("%q refused: %v", in, err)
		}
	}
}

func TestContainerRenderings(t *testing.T) {
	w := ctr("web", "1000:1000")
	cmd, err := RenderContainerRunCommand(w, "docker")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"--cgroup-parent=xhelix-web.slice", "--user 1000:1000", "--cap-drop=ALL", "--security-opt no-new-privileges", "--read-only", "--pids-limit 512", "--name web"} {
		if !strings.Contains(cmd, want) {
			t.Errorf("run command lacks %q:\n%s", want, cmd)
		}
	}
	for _, bad := range []string{"--privileged", "--cap-add", "host", "--device"} {
		if strings.Contains(cmd, bad) {
			t.Errorf("run command contains %q:\n%s", bad, cmd)
		}
	}
	comp, err := RenderContainerCompose(w)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"cgroup_parent: xhelix-web.slice", `user: "1000:1000"`, "cap_drop:", "- ALL", "no-new-privileges:true", "read_only: true", "pids_limit: 512", "privileged: false", "container_name: web"} {
		if !strings.Contains(comp, want) {
			t.Errorf("compose lacks %q:\n%s", want, comp)
		}
	}
	var body []string
	for _, l := range strings.Split(comp, "\n") {
		if !strings.HasPrefix(l, "#") {
			body = append(body, l)
		}
	}
	for _, bad := range []string{"network_mode", "pid:", "ipc:", "restart:", "cap_add", "devices", "/var/run/docker.sock"} {
		if strings.Contains(strings.Join(body, "\n"), bad) {
			t.Errorf("compose contains %q:\n%s", bad, comp)
		}
	}
	unit, err := RenderContainerUnit(w, []string{"-p", "127.0.0.1:8080:80", "nginx:1.27", "nginx", "-g", "daemon off; $X 50%"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ExecCondition=+/usr/local/bin/xhelixctl cage verify web", "After=docker.service xhelix.service", "Requires=xhelix-web.slice docker.service",
		"/usr/local/bin/xhelixctl cage run-container web -- -p 127.0.0.1:8080:80 nginx:1.27 nginx -g", `"daemon off; $$X 50%%"`, "ExecStop=", "Restart=on-failure"} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit lacks %q:\n%s", want, unit)
		}
	}
	// the unit refuses what run-container refuses
	if _, err := RenderContainerUnit(w, []string{"--privileged", "alpine"}); err == nil {
		t.Error("unit rendered for a refused command")
	}
	if _, err := RenderContainerUnit(ctr("web", "0:0"), []string{"alpine"}); err == nil {
		t.Error("unit rendered for root")
	}
	if _, err := RenderContainerCompose(ctr("web", "root")); err == nil {
		t.Error("compose rendered for root")
	}
	if _, err := RenderContainerRunCommand(Workload{Name: "x", Kind: KindSystemd, Unit: "x.service"}, "docker"); err == nil {
		t.Error("run command for a systemd workload")
	}
}
