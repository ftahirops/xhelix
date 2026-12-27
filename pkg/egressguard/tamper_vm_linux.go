//go:build linux && xhelix_vm

package egressguard

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
)

// VMTamperAllow edits the kernel allow map of a cage BEHIND the receipt's back:
// it adds (add=true) or removes (add=false) one tuple of the given cgroup and
// generation. It exists only in the disposable-VM proof fixtures (build tag
// xhelix_vm) to prove that `xhelixctl cage verify --deep` notices and names a
// changed kernel set. It is not part of any shipped binary.
func VMTamperAllow(backend Backend, cgroupID, generation uint64, ep Endpoint, add bool) error {
	e, ok := backend.(*ebpfBackend)
	if !ok {
		return errors.New("egressguard: VMTamperAllow needs the eBPF backend")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	base, err := encodeEndpointKey(cgroupID, ep)
	if err != nil {
		return err
	}
	key := allowKeyFor(base, generation)
	if add {
		return e.allows.Put(key, egressAllowValue{Generation: generation})
	}
	if err := e.allows.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("egressguard: tamper delete: %w", err)
	}
	return nil
}
