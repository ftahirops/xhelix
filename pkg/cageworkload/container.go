package cageworkload

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// Containers as workloads (kind "container").
//
// A container joins the cage by being created under the workload's cage slice:
// with the systemd cgroup driver, `--cgroup-parent=xhelix-NAME.slice` puts its
// scope at /xhelix.slice/xhelix-NAME.slice/docker-<id>.scope (VM-proven), one
// level below the slice the scope filter, the learning key and the egress cage
// are all keyed on. Nothing here talks to a container engine: it builds and
// vets command lines, and the caller runs them after the start gate.
//
// What the cage does NOT see: a container started by anything other than
// `cage run-container` / the rendered unit is not under the slice and is not
// caged. The cage constrains the container's own connect() calls; it does not
// stop a process that can talk to the engine socket from starting another one,
// which is why the engine socket can never be mounted in.

const (
	// ContainerPidsLimit is the default --pids-limit of a caged container.
	ContainerPidsLimit = 512
	maxPidsLimit       = 1 << 20
	maxContainerArg    = 4096
)

// numeric uid:gid only, both non-zero and below 1e9. A bare uid is refused
// because docker then takes the group from the image (often 0), and a name is
// refused because the image's /etc/passwd decides what it means (it may be 0).
var containerUserPattern = regexp.MustCompile(`^[1-9][0-9]{0,8}:[1-9][0-9]{0,8}$`)

func validateContainerUser(name, user string) error {
	if !containerUserPattern.MatchString(user) {
		return fmt.Errorf("workload %q: container user %q must be numeric non-root uid:gid such as 10001:10001 (root, a bare uid or a name is refused: root can leave its cage)", name, user)
	}
	return nil
}

var (
	imagePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,254}$`)
	volumePattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$`)
	networkPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)
	publishPattern = regexp.MustCompile(`^[0-9A-Za-z.:/\[\]-]{1,128}$`)
	limitPattern   = regexp.MustCompile(`^[0-9]{1,12}(\.[0-9]{1,3})?[bkmgBKMG]?$`)
	envNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,254}$`)
)

// ContainerOpts are the seams of the pure builder.
type ContainerOpts struct {
	// Engine is "docker" (default) or "podman".
	Engine string
	// Resolve maps a bind-mount source to its real path (EvalSymlinks in the
	// CLI). nil means the path is only lexically cleaned: callers that start
	// real containers must pass one, and an error from it refuses the mount.
	Resolve func(string) (string, error)
}

// forbiddenBind are trees a container may never see through a bind mount: the
// host's configuration and credentials, the kernel interfaces, the engine's
// own state and sockets, and xhelix's own state. A source that is an ANCESTOR
// of one of these (/, /var, /var/lib, /var/run ...) exposes it and is refused
// too; that is deliberately blunt: bind a narrower directory.
var forbiddenBind = []string{"/etc", "/proc", "/sys", "/dev", "/boot", "/root", "/run", "/var/run",
	"/var/lib/docker", "/var/lib/containerd", "/var/lib/containers", "/var/lib/xhelix", "/var/log/xhelix"}

var forbiddenSocketNames = []string{"docker.sock", "containerd.sock", "podman.sock", "crio.sock", "xhelix.sock", "docker.socket"}

func underOrEqual(p, root string) bool { return p == root || strings.HasPrefix(p, root+"/") }

func checkBindSource(src string, resolve func(string) (string, error)) error {
	if !strings.HasPrefix(src, "/") {
		return fmt.Errorf("bind source %q is not an absolute path", src)
	}
	clean := path.Clean(src)
	if resolve != nil {
		real, err := resolve(clean)
		if err != nil {
			return fmt.Errorf("bind source %q cannot be resolved (%v): refusing", src, err)
		}
		if !strings.HasPrefix(real, "/") {
			return fmt.Errorf("bind source %q resolves to %q", src, real)
		}
		for _, p := range []string{clean, path.Clean(real)} {
			if err := checkBindPath(src, p); err != nil {
				return err
			}
		}
		return nil
	}
	return checkBindPath(src, clean)
}

func checkBindPath(orig, p string) error {
	if p == "/" {
		return fmt.Errorf("bind mount of %q is refused: it is the host root", orig)
	}
	for _, bad := range forbiddenBind {
		if underOrEqual(p, bad) || underOrEqual(bad, p) {
			return fmt.Errorf("bind mount of %q is refused: it is or exposes %s", orig, bad)
		}
	}
	base := path.Base(p)
	for _, s := range forbiddenSocketNames {
		if base == s || strings.HasSuffix(base, "."+s) {
			return fmt.Errorf("bind mount of %q is refused: a container engine or xhelix socket", orig)
		}
	}
	return nil
}

var volumeOpts = map[string]bool{"ro": true, "rw": true, "z": true, "Z": true, "nocopy": true, "rprivate": true, "private": true}

// checkVolume vets one -v/--volume value: [src:]dst[:opts].
func checkVolume(v string, resolve func(string) (string, error)) error {
	if v == "" || strings.ContainsAny(v, "\x00\r\n\"'") {
		return errors.New("empty or malformed volume")
	}
	parts := strings.Split(v, ":")
	if len(parts) > 3 {
		return fmt.Errorf("volume %q: cannot parse", v)
	}
	var src, dst, opts string
	switch len(parts) {
	case 1:
		dst = parts[0]
	case 2:
		src, dst = parts[0], parts[1]
	case 3:
		src, dst, opts = parts[0], parts[1], parts[2]
	}
	if !strings.HasPrefix(dst, "/") {
		return fmt.Errorf("volume %q: destination must be an absolute path", v)
	}
	if opts != "" {
		for _, o := range strings.Split(opts, ",") {
			if !volumeOpts[o] {
				return fmt.Errorf("volume %q: option %q is not allowed (propagation and unknown options are refused)", v, o)
			}
		}
	}
	switch {
	case src == "":
		if len(parts) != 1 {
			return fmt.Errorf("volume %q: empty source", v)
		}
		return nil
	case strings.HasPrefix(src, "/"):
		return checkBindSource(src, resolve)
	case volumePattern.MatchString(src):
		return nil // a named volume
	}
	return fmt.Errorf("volume %q: source is neither an absolute path nor a plain volume name", v)
}

var mountKeys = map[string]bool{"type": true, "source": true, "src": true, "target": true, "destination": true, "dst": true,
	"readonly": true, "ro": true, "bind-propagation": true, "tmpfs-size": true, "tmpfs-mode": true}

func checkMount(v string, resolve func(string) (string, error)) error {
	if v == "" || strings.ContainsAny(v, "\x00\r\n\"'") {
		return errors.New("empty or malformed mount")
	}
	kv := map[string]string{}
	for _, f := range strings.Split(v, ",") {
		k, val, _ := strings.Cut(f, "=")
		if !mountKeys[k] {
			return fmt.Errorf("mount %q: key %q is not allowed", v, k)
		}
		if _, dup := kv[k]; dup {
			return fmt.Errorf("mount %q: %q given twice", v, k)
		}
		kv[k] = val
	}
	if p, ok := kv["bind-propagation"]; ok && p != "rprivate" && p != "private" {
		return fmt.Errorf("mount %q: bind-propagation %q is refused", v, p)
	}
	src := kv["source"]
	if s2, ok := kv["src"]; ok {
		if src != "" {
			return fmt.Errorf("mount %q: source given twice", v)
		}
		src = s2
	}
	switch kv["type"] {
	case "bind":
		return checkBindSource(src, resolve)
	case "volume":
		if src != "" && !volumePattern.MatchString(src) {
			return fmt.Errorf("mount %q: bad volume name", v)
		}
		return nil
	case "tmpfs":
		return nil
	}
	return fmt.Errorf("mount %q: type must be bind, volume or tmpfs", v)
}

// refusedOption explains why an option the cage reserves is refused. Anything
// not here AND not allowed below is refused as unparseable.
var refusedOption = map[string]string{
	"--privileged":         "privileged mode removes the container's confinement",
	"--cap-add":            "capabilities are dropped (--cap-drop=ALL) and cannot be added back",
	"--cap-drop":           "--cap-drop=ALL is fixed",
	"--pid":                "a shared pid namespace shows and signals host or other-cage processes",
	"--ipc":                "a shared ipc namespace is shared memory with the host or another cage",
	"--userns":             "the user namespace mode is fixed",
	"--uts":                "the uts namespace is fixed",
	"--cgroupns":           "the cgroup namespace is fixed",
	"--cgroup-parent":      "the cgroup parent is the workload's cage slice and cannot be overridden",
	"--device":             "host devices are never passed through",
	"--device-cgroup-rule": "host devices are never passed through",
	"--security-opt":       "seccomp, apparmor and no-new-privileges are fixed",
	"--user":               "the user comes from the workload registry",
	"-u":                   "the user comes from the workload registry",
	"--group-add":          "supplementary groups are refused",
	"--name":               "the container name is the workload name",
	"--restart":            "the engine restarting the container itself would bypass the start gate; use the rendered systemd unit",
	"--volumes-from":       "mounts of another container are refused",
	"--read-only":          "--read-only is fixed",
	"--sysctl":             "sysctls are refused",
	"--runtime":            "the runtime is fixed",
	"--gpus":               "host devices are never passed through",
	"--volume-driver":      "volume drivers can bind host paths",
	"--ulimit":             "limits are refused",
	"--env-file":           "use -e, so the vetted command line shows every variable",
	"--link":               "legacy link; use a user-defined --network",
	"--publish-all":        "-P publishes every exposed port; use -p",
	"-P":                   "-P publishes every exposed port; use -p",
}

type optKind int

const (
	optBool optKind = iota
	optValue
)

// allowedOption: what the vetted builder passes through.
var allowedOption = map[string]optKind{
	"--rm": optBool, "--init": optBool, "--detach": optBool, "-d": optBool, "--interactive": optBool, "-i": optBool, "--tty": optBool, "-t": optBool,
	"--env": optValue, "-e": optValue, "--publish": optValue, "-p": optValue, "--expose": optValue, "--volume": optValue, "-v": optValue,
	"--mount": optValue, "--tmpfs": optValue, "--memory": optValue, "-m": optValue, "--cpus": optValue, "--pids-limit": optValue,
	"--workdir": optValue, "-w": optValue, "--entrypoint": optValue, "--hostname": optValue, "--label": optValue, "-l": optValue,
	"--network": optValue, "--net": optValue, "--dns": optValue, "--stop-timeout": optValue,
}

func canon(name string) string {
	switch name {
	case "--net":
		return "--network"
	}
	return name
}

func hasCtl(s string) bool { return strings.ContainsAny(s, "\x00\r\n") }

// vetValue checks one allowed option's value.
func vetValue(name, val string, o ContainerOpts) error {
	if hasCtl(val) || len(val) > maxContainerArg {
		return errors.New("value has a control character or is too long")
	}
	switch name {
	case "--env", "-e":
		k, _, _ := strings.Cut(val, "=")
		if !envNamePattern.MatchString(k) {
			return fmt.Errorf("bad environment variable %q", k)
		}
	case "--publish", "-p", "--expose":
		if !publishPattern.MatchString(val) {
			return fmt.Errorf("bad port specification %q", val)
		}
	case "--volume", "-v":
		return checkVolume(val, o.Resolve)
	case "--mount":
		return checkMount(val, o.Resolve)
	case "--tmpfs":
		dst, _, _ := strings.Cut(val, ":")
		if !strings.HasPrefix(dst, "/") || strings.ContainsAny(val, "\"'") {
			return fmt.Errorf("tmpfs %q: need an absolute destination", val)
		}
	case "--memory", "-m", "--cpus", "--stop-timeout":
		if !limitPattern.MatchString(val) {
			return fmt.Errorf("bad value %q", val)
		}
	case "--network":
		if val == "host" || strings.Contains(val, ":") || val == "" || !networkPattern.MatchString(val) {
			return fmt.Errorf("--network %q: only none, bridge or a user-defined network name are allowed (host and container:/ns: share another network namespace)", val)
		}
	case "--hostname", "--label", "-l", "--dns", "--workdir", "-w", "--entrypoint":
		if val == "" && name != "--entrypoint" {
			return errors.New("empty value")
		}
	}
	return nil
}

// ContainerRunArgs builds the hardened `docker run` argv for a container
// workload from the caller's tokens: docker options, then the image, then the
// container's command. PURE: it neither reads the environment nor runs
// anything. It is the single place that decides what may start inside a cage
// slice; the CLI and the rendered systemd unit both go through it.
//
// The hardening is emitted first and the caller cannot repeat or override any
// of it. Every option not on the allow list is refused (fail closed), and the
// reserved ones are refused with their reason.
func ContainerRunArgs(w Workload, o ContainerOpts, in []string) ([]string, error) {
	if w.Kind != KindContainer {
		return nil, fmt.Errorf("workload %q is kind %q, not %q", w.Name, w.Kind, KindContainer)
	}
	if err := w.Validate(); err != nil {
		return nil, err
	}
	engine := o.Engine
	switch engine {
	case "":
		engine = "docker"
	case "docker", "podman":
	default:
		return nil, fmt.Errorf("container engine %q: want docker or podman", engine)
	}
	pids := ContainerPidsLimit
	var rest []string
	i := 0
	for ; i < len(in); i++ {
		a := in[i]
		if hasCtl(a) || len(a) > maxContainerArg {
			return nil, errors.New("argument contains a control character or is too long")
		}
		if a == "--" {
			return nil, errors.New(`"--" inside the options is ambiguous: refusing`)
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			break // the image
		}
		name, val, hasVal := a, "", false
		if strings.HasPrefix(a, "--") {
			name, val, hasVal = strings.Cut(a, "=")
		} else if len(a) > 2 {
			// A short cluster is only legal when every letter is a boolean.
			for _, c := range a[1:] {
				if k, ok := allowedOption["-"+string(c)]; !ok || k != optBool {
					if why, bad := refusedOption["-"+string(c)]; bad {
						return nil, fmt.Errorf("option %s refused: %s", a, why)
					}
					return nil, fmt.Errorf("option %q cannot be parsed (attached values and mixed clusters are refused; write -x VALUE)", a)
				}
			}
			rest = append(rest, a)
			continue
		}
		if why, bad := refusedOption[name]; bad {
			return nil, fmt.Errorf("option %s refused: %s", name, why)
		}
		kind, ok := allowedOption[name]
		if !ok {
			return nil, fmt.Errorf("option %q is not supported by cage run-container (refusing what it cannot vet)", name)
		}
		if kind == optBool {
			if hasVal {
				return nil, fmt.Errorf("option %s takes no value", name)
			}
			rest = append(rest, name)
			continue
		}
		if !hasVal {
			if i+1 >= len(in) {
				return nil, fmt.Errorf("option %s needs a value", name)
			}
			i++
			val = in[i]
		}
		if err := vetValue(canon(name), val, o); err != nil {
			return nil, fmt.Errorf("option %s: %w", name, err)
		}
		if name == "--pids-limit" {
			n, err := strconv.Atoi(val)
			if err != nil || n < 1 || n > maxPidsLimit {
				return nil, fmt.Errorf("--pids-limit %q: need a positive number up to %d", val, maxPidsLimit)
			}
			pids = n
			continue
		}
		rest = append(rest, name, val)
	}
	if i >= len(in) {
		return nil, errors.New("no image given")
	}
	for _, a := range in[i:] {
		if hasCtl(a) || len(a) > maxContainerArg {
			return nil, errors.New("argument contains a control character or is too long")
		}
	}
	image := in[i]
	if !imagePattern.MatchString(image) {
		return nil, fmt.Errorf("image %q is not a valid image reference", image)
	}
	out := []string{engine, "run",
		"--name", w.Name,
		"--cgroup-parent=" + w.SliceUnit(),
		"--user", w.User,
		"--cap-drop=ALL",
		"--security-opt", "no-new-privileges",
		"--read-only",
		"--pids-limit", strconv.Itoa(pids)}
	out = append(out, rest...)
	out = append(out, image)
	return append(out, in[i+1:]...), nil
}

func shellQuote(s string) string {
	if s != "" && strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_@%+=:,./-") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// RenderContainerRunCommand is the ready-to-run hardened command for the
// owner to read; the image is a placeholder.
func RenderContainerRunCommand(w Workload, engine string) (string, error) {
	argv, err := ContainerRunArgs(w, ContainerOpts{Engine: engine}, []string{"IMAGE"})
	if err != nil {
		return "", err
	}
	parts := make([]string, len(argv))
	for i, a := range argv {
		parts[i] = shellQuote(a)
	}
	return strings.Join(parts, " ") + "\n", nil
}

// RenderContainerCompose is the docker-compose service equivalent. Compose
// itself cannot run the start gate: start it from the rendered unit.
func RenderContainerCompose(w Workload) (string, error) {
	if w.Kind != KindContainer {
		return "", fmt.Errorf("workload %q is kind %q, not %q", w.Name, w.Kind, KindContainer)
	}
	if err := w.Validate(); err != nil {
		return "", err
	}
	return fmt.Sprintf(`# xhelix workload %[1]q. Start it from the systemd unit (it carries the start gate),
# not by hand. Do not add: privileged, cap_add, devices, network_mode/pid/ipc: host,
# the docker socket, or restart: (the engine would restart it without the gate).
services:
  %[1]s:
    image: IMAGE
    container_name: %[1]s
    cgroup_parent: %[2]s
    user: %[3]q
    cap_drop:
      - ALL
    security_opt:
      - "no-new-privileges:true"
    read_only: true
    pids_limit: %[4]d
    privileged: false
`, w.Name, w.SliceUnit(), w.User, ContainerPidsLimit), nil
}

// unitQuote renders one ExecStart word. systemd expands $ and % even inside
// quotes, so both are doubled.
func unitQuote(s string) string {
	esc := strings.NewReplacer("%", "%%", "$", "$$")
	if s != "" && strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_@+=:,./-") == "" {
		return s
	}
	q := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s)
	return `"` + esc.Replace(q) + `"`
}

// RenderContainerUnit is the systemd unit that runs the container with the
// fail-closed start gate. args are the tokens after `--` of `cage run-container`
// (options, image, command); they are vetted with ContainerRunArgs so the unit
// can never hold a command that run-container would refuse.
func RenderContainerUnit(w Workload, args []string) (string, error) {
	if _, err := ContainerRunArgs(w, ContainerOpts{}, args); err != nil {
		return "", err
	}
	words := make([]string, len(args))
	for i, a := range args {
		words[i] = unitQuote(a)
	}
	return fmt.Sprintf(`# Installed for xhelix workload %[1]q (container). Install as /etc/systemd/system/xhelix-container-%[1]s.service.
# The container is created under %[2]s, so the scoped sensor, learning and the egress cage cover it.
[Unit]
Description=xhelix caged container %[1]s
After=docker.service xhelix.service
Requires=%[2]s docker.service

[Service]
Type=simple
# Start gate: unless the cage is verified (or the workload was never caged) systemd SKIPS the start:
# "systemctl start" still returns 0, the unit stays inactive, and no container is created.
ExecCondition=+%[3]s cage verify %[1]s
# A stale container with this name would make docker run fail (or keep an uncaged one alive).
ExecStartPre=-/usr/bin/docker rm -f %[1]s
ExecStart=%[3]s cage run-container %[1]s -- %[4]s
ExecStop=-/usr/bin/docker stop %[1]s
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
`, w.Name, w.SliceUnit(), GateCommand, strings.Join(words, " ")), nil
}
