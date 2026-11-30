package ebpf

import (
	"encoding/binary"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

func fcgiNV(k, v string) []byte {
	return append(append([]byte{byte(len(k)), byte(len(v))}, k...), v...)
}

func unixPayload(sk, peer, ino uint64, side byte, clen uint32, captured []byte) []byte {
	return unixPayloadSized(sk, peer, ino, side, clen, captured, 1024)
}

func unixPayloadSized(sk, peer, ino uint64, side byte, clen uint32, captured []byte, bufSize int) []byte {
	b := make([]byte, 40+bufSize)
	binary.LittleEndian.PutUint64(b[0:], sk)
	binary.LittleEndian.PutUint64(b[8:], peer)
	binary.LittleEndian.PutUint64(b[16:], ino)
	b[28] = side
	binary.LittleEndian.PutUint32(b[32:], clen)
	binary.LittleEndian.PutUint32(b[36:], uint32(len(captured)))
	copy(b[40:], captured)
	return b
}

func decodeUnix(payload []byte) model.Event {
	ev := model.NewEvent("ebpf", model.SeverityInfo)
	decodeFCGIUnixEvent(&ev, payload)
	return ev
}

func TestDecodeFCGIUnixClientRemoteTuple(t *testing.T) {
	var params []byte
	for _, kv := range [][2]string{{"REMOTE_ADDR", "203.0.113.7"}, {"REMOTE_PORT", "51234"}, {"SERVER_PORT", "80"},
		{"SERVER_NAME", "wp.test"}, {"REQUEST_URI", "/x?token=1"},
		// client-controlled headers: never used for the edge peer
		{"HTTP_X_FORWARDED_FOR", "198.51.100.99"}, {"HTTP_X_REAL_IP", "198.51.100.98"}, {"HTTP_REMOTE_ADDR", "198.51.100.97"}, {"HTTP_REMOTE_PORT", "1"}} {
		params = append(params, fcgiNV(kv[0], kv[1])...)
	}
	ev := decodeUnix(unixPayload(0xC1, 0xA1, 7, 0, uint32(len(params)), params))
	tg := ev.Tags
	if tg["kind"] != "fcgi_client" || tg["fcgi_remote_addr"] != "203.0.113.7" || tg["fcgi_remote_port"] != "51234" || tg["fcgi_server_port"] != "80" ||
		tg["fcgi_sk"] != "c1" || tg["fcgi_peer"] != "a1" || tg["fcgi_ino"] != "7" || tg["fcgi_params_hash"] == "" || tg["http_uri"] != "/x" {
		t.Fatalf("tags=%v", tg)
	}
}

// X-Forwarded-For and every HTTP_* header can never create an edge peer.
func TestDecodeFCGIUnixXFFNeverUsed(t *testing.T) {
	params := append(fcgiNV("HTTP_X_FORWARDED_FOR", "198.51.100.99"), fcgiNV("HTTP_REMOTE_ADDR", "198.51.100.97")...)
	params = append(params, fcgiNV("SERVER_NAME", "wp.test")...)
	ev := decodeUnix(unixPayload(1, 2, 7, 0, uint32(len(params)), params))
	if ev.Tags["fcgi_remote_addr"] != "" || ev.Tags["fcgi_remote_port"] != "" {
		t.Fatalf("header became an edge peer: %v", ev.Tags)
	}
}

// Invalid / zoned / out-of-range peers are dropped, not guessed.
func TestDecodeFCGIUnixRejectsBadPeers(t *testing.T) {
	for _, c := range [][2]string{{"fe80::1%eth0", "1"}, {"not-an-ip", "1"}, {"203.0.113.7", "0"}, {"203.0.113.7", "70000"}, {"unix:/run/x", "0"}} {
		params := append(fcgiNV("REMOTE_ADDR", c[0]), fcgiNV("REMOTE_PORT", c[1])...)
		ev := decodeUnix(unixPayload(1, 2, 7, 0, uint32(len(params)), params))
		if ev.Tags["fcgi_remote_port"] != "" || (ev.Tags["fcgi_remote_addr"] != "" && c[0] != "203.0.113.7") {
			t.Fatalf("%v accepted: %v", c, ev.Tags)
		}
	}
	// v4-mapped is canonicalised so it matches the kernel accept record
	params := append(fcgiNV("REMOTE_ADDR", "::ffff:203.0.113.7"), fcgiNV("REMOTE_PORT", "9")...)
	if ev := decodeUnix(unixPayload(1, 2, 7, 0, uint32(len(params)), params)); ev.Tags["fcgi_remote_addr"] != "203.0.113.7" {
		t.Fatalf("v4-mapped: %v", ev.Tags)
	}
}

// The worker's recv covers content+padding while nginx's capture covers the
// content: both must hash identically.
func TestDecodeFCGIUnixHashIgnoresPadding(t *testing.T) {
	params := append(fcgiNV("REMOTE_ADDR", "203.0.113.7"), fcgiNV("REMOTE_PORT", "5")...)
	client := decodeUnix(unixPayload(0xC, 0xA, 7, 0, uint32(len(params)), params))
	padded := append(append([]byte{}, params...), 0, 0, 0)
	server := decodeUnix(unixPayload(0xA, 0xC, 7, 1, uint32(len(params)), padded))
	if server.Tags["kind"] != "fcgi_request" || server.Tags["fcgi_side"] != "server" {
		t.Fatalf("server tags=%v", server.Tags)
	}
	if client.Tags["fcgi_params_hash"] != server.Tags["fcgi_params_hash"] || client.Tags["fcgi_sk"] != server.Tags["fcgi_peer"] {
		t.Fatalf("hash/pair: client=%v server=%v", client.Tags, server.Tags)
	}
	// different content => different hash
	other := decodeUnix(unixPayload(0xA, 0xC, 7, 1, uint32(len(params)), append(append([]byte{}, params...)[:len(params)-1], 'X')))
	if other.Tags["fcgi_params_hash"] == client.Tags["fcgi_params_hash"] {
		t.Fatal("hash does not cover content")
	}
}

func TestDecodeFCGIUnixShortPayload(t *testing.T) {
	ev := decodeUnix([]byte{1, 2, 3})
	if ev.Tags["kind"] != "fcgi_request" || ev.Tags["fcgi_sk"] != "" {
		t.Fatalf("%v", ev.Tags)
	}
}

func TestDecodeFCGIUnixCarriesDevice(t *testing.T) {
	p := unixPayload(1, 2, 7, 0, 4, fcgiNV("A", "b"))
	binary.LittleEndian.PutUint32(p[24:], 0x800001)
	if ev := decodeUnix(p); ev.Tags["fcgi_dev"] != "8388609" {
		t.Fatalf("tags=%v", ev.Tags)
	}
}

// A long QUERY_STRING pushes REMOTE_ADDR past the old 1024-byte capture. The
// kernel now emits a 2048-byte record for such requests; the tuple is read from
// it. When even that is not enough the pair is cut short and is NOT parsed
// (no guess from SERVER_PORT or a partial value).
func TestDecodeFCGIUnixLongQueryKeepsRemoteTuple(t *testing.T) {
	long := make([]byte, 1500)
	for i := range long {
		long[i] = 'q'
	}
	var params []byte
	params = append(params, fcgiNV("SERVER_PORT", "80")...)
	// values > 127 bytes need the 4-byte length form
	big := []byte{12, 0x80, 0, byte(len(long) >> 8), byte(len(long))}
	big = append(big, []byte("QUERY_STRING")...)
	big = append(big, long...)
	params = append(params, big...)
	params = append(params, fcgiNV("REMOTE_ADDR", "203.0.113.7")...)
	params = append(params, fcgiNV("REMOTE_PORT", "51234")...)
	// 2048-byte capture: tuple survives
	ev := decodeUnix(unixPayloadSized(1, 2, 7, 0, uint32(len(params)), params, 2048))
	if ev.Tags["fcgi_remote_addr"] != "203.0.113.7" || ev.Tags["fcgi_remote_port"] != "51234" {
		t.Fatalf("2048 capture lost the tuple: %v", ev.Tags)
	}
	// the old 1024-byte capture cuts it off: absent, and SERVER_PORT alone creates nothing
	cut := params[:1024]
	ev = decodeUnix(unixPayload(1, 2, 7, 0, uint32(len(params)), cut))
	if ev.Tags["fcgi_remote_addr"] != "" || ev.Tags["fcgi_remote_port"] != "" || ev.Tags["fcgi_server_port"] != "80" {
		t.Fatalf("cut capture: %v", ev.Tags)
	}
	// REMOTE_ADDR intact but REMOTE_PORT cut mid-value: the port is not guessed
	cut2 := params[:len(params)-2] // "5123" of "51234" would be a WRONG port if parsed
	ev = decodeUnix(unixPayloadSized(1, 2, 7, 0, uint32(len(params)), cut2, 2048))
	if ev.Tags["fcgi_remote_port"] != "" {
		t.Fatalf("partial REMOTE_PORT was parsed: %v", ev.Tags)
	}
}
