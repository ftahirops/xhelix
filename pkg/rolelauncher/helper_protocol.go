// Package rolelauncher implements a protected parent/fixed-helper launch boundary.
// Helper reports never authorize receipt signing without independent parent readback.
package rolelauncher

const (
	HelperProtocolVersion = 1
	HelperPacketLimit     = 16 << 10
	HelperControlFD       = 3
	HelperErrorFD         = 4
	HelperExecutableFD    = 5
	HelperCgroupFD        = 6
	HelperImageFD         = 7
)

// HelperConfig arrives only on the parent-private kernel-authenticated socket.
// It contains no keys, secret values, authority descriptors or receipt handles.
type HelperConfig struct {
	Version          int      `json:"version"`
	Nonce            string   `json:"nonce"`
	ParentPID        uint32   `json:"parent_pid"`
	ParentUID        uint32   `json:"parent_uid"`
	UID              uint32   `json:"uid"`
	GID              uint32   `json:"gid"`
	CgroupID         uint64   `json:"cgroup_id"`
	Profile          string   `json:"profile"`
	ExecutableSHA256 string   `json:"executable_sha256"`
	Argv             []string `json:"argv"`
	Env              []string `json:"env"`
	TimeoutMS        uint32   `json:"timeout_ms"`
}
type HelperPacket struct {
	Version      int    `json:"version"`
	Nonce        string `json:"nonce"`
	Stage        string `json:"stage"`
	Error        string `json:"error,omitempty"`
	FailureStage string `json:"failure_stage,omitempty"`
	Errno        uint32 `json:"errno,omitempty"`
}

const (
	WatchdogParentPIDFD      = 3
	WatchdogApplicationPIDFD = 4
	WatchdogCgroupFD         = 5
	WatchdogControlFD        = 6
	WatchdogImageFD          = 7
)

// WatchdogConfig is supplied on the separate protected watchdog channel. The
// target cgroup must be exclusive to this one launch; policy forbids app moves.
type WatchdogConfig struct {
	Version        int    `json:"version"`
	Nonce          string `json:"nonce"`
	ParentPID      uint32 `json:"parent_pid"`
	ApplicationPID uint32 `json:"application_pid"`
	CgroupID       uint64 `json:"cgroup_id"`
	TimeoutMS      uint32 `json:"timeout_ms"`
}

// Failure stages are fixed code locations, never caller values or error text.
const (
	HelperFailUnknown           = "unknown"
	HelperFailRoot              = "root"
	HelperFailErrorFD           = "error-fd"
	HelperFailControl           = "control-parent"
	HelperFailHello             = "hello"
	HelperFailConfigRead        = "config-read"
	HelperFailConfigDecode      = "config-decode"
	HelperFailConfigValidate    = "config-validate"
	HelperFailExecutable        = "executable"
	HelperFailCgroup            = "cgroup"
	HelperFailStdio             = "stdio"
	HelperFailDescriptors       = "descriptors"
	HelperFailCloseExtra        = "close-extra"
	HelperFailCapabilityABI     = "capability-abi"
	HelperFailKeepCaps          = "keepcaps"
	HelperFailBounding          = "bounding"
	HelperFailAmbient           = "ambient"
	HelperFailGroups            = "groups"
	HelperFailGID               = "gid"
	HelperFailUID               = "uid"
	HelperFailCapset            = "capset"
	HelperFailNNP               = "nnp"
	HelperFailDumpable          = "dumpable"
	HelperFailParentSignal      = "parent-signal"
	HelperFailParentLive        = "parent-live"
	HelperFailCredentials       = "credentials"
	HelperFailAppArmorOpen      = "apparmor-open"
	HelperFailAppArmorWrite     = "apparmor-write"
	HelperFailPrepared          = "prepared"
	HelperFailMeasureWait       = "measure-wait"
	HelperFailMeasured          = "measured"
	HelperFailExecWait          = "exec-wait"
	HelperFailExecutableRecheck = "executable-recheck"
	HelperFailExec              = "exec"
	HelperFailureLimit          = 4 << 10
)

func validHelperFailureStage(stage string) bool {
	switch stage {
	case HelperFailUnknown, HelperFailRoot, HelperFailErrorFD, HelperFailControl, HelperFailHello, HelperFailConfigRead, HelperFailConfigDecode, HelperFailConfigValidate, HelperFailExecutable, HelperFailCgroup, HelperFailStdio, HelperFailDescriptors, HelperFailCloseExtra, HelperFailCapabilityABI, HelperFailKeepCaps, HelperFailBounding, HelperFailAmbient, HelperFailGroups, HelperFailGID, HelperFailUID, HelperFailCapset, HelperFailNNP, HelperFailDumpable, HelperFailParentSignal, HelperFailParentLive, HelperFailCredentials, HelperFailAppArmorOpen, HelperFailAppArmorWrite, HelperFailPrepared, HelperFailMeasureWait, HelperFailMeasured, HelperFailExecWait, HelperFailExecutableRecheck, HelperFailExec:
		return true
	}
	return false
}
