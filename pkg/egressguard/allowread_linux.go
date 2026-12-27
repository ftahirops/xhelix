//go:build linux

package egressguard

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sort"
)

// decodeEndpointKey is the inverse of encodeEndpointKey for a base key.
func decodeEndpointKey(key [48]byte) (Endpoint, error) {
	var ep Endpoint
	switch binary.LittleEndian.Uint32(key[8:12]) {
	case 2: // AF_INET
		ep.IP = netip.AddrFrom4([4]byte{key[24], key[25], key[26], key[27]})
	case 10: // AF_INET6
		var a [16]byte
		copy(a[:], key[28:44])
		ep.IP = netip.AddrFrom16(a)
	default:
		return ep, errors.New("egressguard: allow tuple has an unknown address family")
	}
	ep.Protocol = uint8(binary.LittleEndian.Uint32(key[12:16]))
	ep.Port = uint16(key[16])<<8 | uint16(key[17])
	return ep, ep.Validate()
}

// ReadWorkloadAllows verifies the receipt against the kernel (generation,
// count, digest, hooks), then lists the tuples of its active generation.
func (e *ebpfBackend) ReadWorkloadAllows(receipt WorkloadPolicyReceipt) ([]Endpoint, error) {
	if !receipt.Verified() {
		return nil, errors.New("egressguard: valid workload policy receipt required")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.verifyEgressReceiptLocked(receipt); err != nil {
		return nil, err
	}
	return e.listAllowsLocked(receipt)
}

// ReadWorkloadAllowsRaw lists the tuples of the receipt's cgroup and generation
// without verifying the receipt's count/digest/hooks (AllowRawReadBackend). It
// still requires the cgroup's active policy row to be at that generation, so
// it never lists a different generation's tuples.
func (e *ebpfBackend) ReadWorkloadAllowsRaw(receipt WorkloadPolicyReceipt) ([]Endpoint, error) {
	if !receipt.Verified() {
		return nil, errors.New("egressguard: valid workload policy receipt required")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.policies == nil || e.allows == nil {
		return nil, errors.New("egressguard: active owned policy maps unavailable")
	}
	var current egressPolicyState
	if err := e.policies.Lookup(receipt.CGroupID, &current); err != nil {
		return nil, fmt.Errorf("egressguard: read active policy state: %w", err)
	}
	if current.State != egressPolicyActive || current.Generation != receipt.Generation {
		return nil, errors.New("egressguard: active policy generation differs from workload receipt")
	}
	return e.listAllowsLocked(receipt)
}

func (e *ebpfBackend) listAllowsLocked(receipt WorkloadPolicyReceipt) ([]Endpoint, error) {
	var out []Endpoint
	iterator := e.allows.Iterate()
	var key [48]byte
	var value egressAllowValue
	for iterator.Next(&key, &value) {
		if binary.LittleEndian.Uint64(key[:8]) != receipt.CGroupID || value.Generation != receipt.Generation {
			continue
		}
		ep, err := decodeEndpointKey(baseAllowKey(key))
		if err != nil {
			return nil, err
		}
		out = append(out, ep)
	}
	if err := iterator.Err(); err != nil {
		return nil, fmt.Errorf("egressguard: enumerate allow tuples: %w", err)
	}
	sort.Slice(out, func(i, j int) bool {
		if c := out[i].IP.Compare(out[j].IP); c != 0 {
			return c < 0
		}
		if out[i].Protocol != out[j].Protocol {
			return out[i].Protocol < out[j].Protocol
		}
		return out[i].Port < out[j].Port
	})
	return out, nil
}
