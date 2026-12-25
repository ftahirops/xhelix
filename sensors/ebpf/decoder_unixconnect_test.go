package ebpf

import (
	"encoding/binary"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

// unixConnPayload builds an XH_EV_UNIX_CONNECT payload: len u32, flavor u32,
// path[108] (sun_path as the peer bound it).
func unixConnPayload(n uint32, flavor uint32, path []byte) []byte {
	b := make([]byte, 16+108)
	binary.LittleEndian.PutUint64(b[0:], 4242)
	binary.LittleEndian.PutUint32(b[8:], n)
	binary.LittleEndian.PutUint32(b[12:], flavor)
	copy(b[16:], path)
	return b
}

func decodeUnixConn(payload []byte) model.Event {
	ev := model.NewEvent(sensorForKind(KindUnixConnect), model.SeverityNotice)
	decodeUnixConnectEvent(payload, &ev)
	return ev
}

func TestUnixConnectKindIsOwnSensor(t *testing.T) {
	// A distinct sensor keeps every ebpf.net consumer (connstate, flow stats,
	// threat intel, beacon) away from a record that has no IP tuple.
	if sensorForKind(KindUnixConnect) != "ebpf.unix" || KindUnixConnect.String() != "unix_connect" {
		t.Fatalf("sensor=%q kind=%q", sensorForKind(KindUnixConnect), KindUnixConnect.String())
	}
}

func TestDecodeUnixConnectPath(t *testing.T) {
	p := "/run/relay/relay.sock"
	ev := decodeUnixConn(unixConnPayload(uint32(len(p)+1), 0, append([]byte(p), 0)))
	if ev.Tags["src_slice_id"] != "4242" || ev.Tags["unix_connect"] != "true" || ev.Tags["unix_path"] != p || ev.Tags["unix_flavor"] != "stream" {
		t.Fatalf("tags=%v", ev.Tags)
	}
}

// The kernel reports sun_path with the trailing NUL of a pathname socket; the
// path must not carry it, and bytes past len (stack garbage) must not leak.
func TestDecodeUnixConnectTruncatesAtLenAndNUL(t *testing.T) {
	raw := append([]byte("/run/a.sock"), 0)
	raw = append(raw, []byte("GARBAGE")...)
	ev := decodeUnixConn(unixConnPayload(uint32(len("/run/a.sock")+1), 1, raw))
	if ev.Tags["unix_path"] != "/run/a.sock" || ev.Tags["unix_flavor"] != "dgram" {
		t.Fatalf("tags=%v", ev.Tags)
	}
}

// An abstract name starts with a NUL byte: reported as "@name" (the pipeline's
// contract); the length comes from len because the name may hold NULs.
func TestDecodeUnixConnectAbstract(t *testing.T) {
	name := append([]byte{0}, []byte("relay-abstract")...)
	ev := decodeUnixConn(unixConnPayload(uint32(len(name)), 0, name))
	if ev.Tags["unix_path"] != "@relay-abstract" {
		t.Fatalf("tags=%v", ev.Tags)
	}
}

// A hostile len beyond the buffer is clamped, never a panic.
func TestDecodeUnixConnectBounds(t *testing.T) {
	ev := decodeUnixConn(unixConnPayload(5000, 0, []byte("/x")))
	if ev.Tags["unix_path"] != "/x" {
		t.Fatalf("tags=%v", ev.Tags)
	}
	ev = decodeUnixConn([]byte{1, 2})
	if ev.Tags["unix_connect"] == "true" {
		t.Fatalf("short payload produced a connect: %v", ev.Tags)
	}
}
