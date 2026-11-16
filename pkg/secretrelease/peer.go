package secretrelease

// HostNamespaces must come from independently approved host startup authority,
// not the application or automatic acceptance of the daemon's current view.
// In particular PID must name the initial host PID namespace used by BPF IDs.
type HostNamespaces struct{ PID, Cgroup, User, Mount uint64 }

// PeerSnapshot is a bounded current leader/process view, not module attribution
// or proof of every thread's credentials or immutable role confinement.
type PeerSnapshot struct {
	Peer       Peer
	BootID     string
	StartTicks uint64
	CgroupID   uint64
}
