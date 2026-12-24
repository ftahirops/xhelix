//go:build linux

package egressguard

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"

	"github.com/cilium/ebpf"
)

// Allow rows are generation-scoped: the key tail (bytes 44:48, the key's
// explicit tail_pad) carries the low 32 bits of the policy generation, and the
// value carries the full generation. The BPF programs build the same key from
// the policy row they read, so two generations of one cgroup coexist in the map
// and the policy-row update is the single atomic switch between them.

// allowKeyFor returns the allow-map key of a base endpoint key at a generation.
func allowKeyFor(base [48]byte, generation uint64) [48]byte {
	key := base
	binary.LittleEndian.PutUint32(key[44:48], uint32(generation))
	return key
}

// baseAllowKey strips the generation discriminator.
func baseAllowKey(key [48]byte) [48]byte {
	copy(key[44:48], []byte{0, 0, 0, 0})
	return key
}

func allowKeyGenerationMatches(key [48]byte, generation uint64) bool {
	return binary.LittleEndian.Uint32(key[44:48]) == uint32(generation)
}

// allowSetDigest binds a receipt to the exact tuple set (not just its size).
func allowSetDigest(base [][48]byte) string {
	sorted := make([][48]byte, len(base))
	copy(sorted, base)
	sort.Slice(sorted, func(i, j int) bool { return string(sorted[i][:]) < string(sorted[j][:]) })
	h := sha256.New()
	h.Write([]byte("xhelix.egress.allowset.v1\x00"))
	for _, k := range sorted {
		h.Write(k[:])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// activeAllowSetLocked counts and digests the tuples of ONE generation of a
// cgroup. Tuples of other generations (a staged replacement that never became
// active, or a superseded set whose cleanup failed) are unreachable by the
// kernel programs and are ignored here; they are pruned by the next
// replacement or reconcile. A tuple of the wanted generation whose key does
// not carry that generation is a malformed row and an error.
func (e *ebpfBackend) activeAllowSetLocked(cgroupID, generation uint64) (int, string, error) {
	var bases [][48]byte
	iterator := e.allows.Iterate()
	var key [48]byte
	var value egressAllowValue
	for iterator.Next(&key, &value) {
		if binary.LittleEndian.Uint64(key[:8]) != cgroupID || value.Generation != generation {
			continue
		}
		if !allowKeyGenerationMatches(key, generation) {
			return 0, "", errors.New("egressguard: allow tuple key does not carry its generation")
		}
		bases = append(bases, baseAllowKey(key))
	}
	if err := iterator.Err(); err != nil {
		return 0, "", fmt.Errorf("egressguard: enumerate allow tuples: %w", err)
	}
	return len(bases), allowSetDigest(bases), nil
}

func (e *ebpfBackend) countActiveAllowLocked(cgroupID, generation uint64) (int, error) {
	n, _, err := e.activeAllowSetLocked(cgroupID, generation)
	return n, err
}

// pruneOtherGenerationsLocked deletes the cgroup's allow tuples that do not
// belong to keep. They are unreachable (the kernel compares the policy row's
// generation), so removing them cannot change any decision.
func (e *ebpfBackend) pruneOtherGenerationsLocked(cgroupID, keep uint64) error {
	var stale [][48]byte
	for key, generation := range e.allowKeys {
		if binary.LittleEndian.Uint64(key[:8]) == cgroupID && generation != keep {
			stale = append(stale, key)
		}
	}
	var first error
	for _, key := range stale {
		if err := e.allows.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			if first == nil {
				first = err
			}
			continue
		}
		delete(e.allowKeys, key)
	}
	return first
}
