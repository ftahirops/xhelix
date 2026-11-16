//go:build !linux

package secretrelease

import (
	"fmt"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

type PeerObserver struct{}
type PinnedPeer struct{}

func (*PinnedPeer) ownedBy(*PeerObserver) bool { return false }

func (*PeerObserver) NativeHealth() (string, bool) { return "", false }

func NewPeerObserver(HostNamespaces) (*PeerObserver, error) {
	return nil, fmt.Errorf("native live peer observation requires Linux")
}
func (*PeerObserver) Close() error { return nil }
func (*PeerObserver) Pin(uint32, uint32) (*PinnedPeer, error) {
	return nil, fmt.Errorf("native live peer observation requires Linux")
}
func (*PinnedPeer) Peer() Peer   { return Peer{} }
func (*PinnedPeer) Close() error { return nil }
func (*PinnedPeer) Snapshot() (PeerSnapshot, error) {
	return PeerSnapshot{}, fmt.Errorf("native live peer observation requires Linux")
}
func (*PinnedPeer) Check(workloadidentity.ObservedProcess) error {
	return fmt.Errorf("native live peer observation requires Linux")
}

func (*PinnedPeer) withBoundary(func(Peer, func(workloadidentity.ObservedProcess) error) error) error {
	return fmt.Errorf("native live peer observation requires Linux")
}

func (*PeerObserver) validateSocketView(string) error {
	return fmt.Errorf("native socket host view requires Linux")
}
