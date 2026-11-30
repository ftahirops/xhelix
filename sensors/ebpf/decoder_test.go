package ebpf

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

// buildHdr writes an xh_event_hdr matching the C layout.
func buildHdr(kind EventKind, pid, ppid, uid uint32, comm string) []byte {
	var buf bytes.Buffer
	binary.Write(&buf, binary.LittleEndian, uint64(0xdeadbeef)) // ts_ns
	binary.Write(&buf, binary.LittleEndian, uint32(kind))
	binary.Write(&buf, binary.LittleEndian, pid)
	binary.Write(&buf, binary.LittleEndian, uint32(0)) // tid
	binary.Write(&buf, binary.LittleEndian, ppid)
	binary.Write(&buf, binary.LittleEndian, uid)
	binary.Write(&buf, binary.LittleEndian, uint32(0)) // gid
	binary.Write(&buf, binary.LittleEndian, uint64(0)) // cgroup_id
	var c [16]byte
	copy(c[:], comm)
	buf.Write(c[:])
	return buf.Bytes()
}

func TestDecodeShortRecord(t *testing.T) {
	if _, err := Decode([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected error for short record")
	}
}

func TestDecodeProcSpawn(t *testing.T) {
	hdr := buildHdr(KindProcSpawn, 1234, 1, 0, "bash")
	var path [256]byte
	copy(path[:], "/usr/bin/bash")
	hdr = append(hdr, path[:]...)
	hdr = append(hdr, 0, 0, 0, 0) // from_memfd = 0

	ev, err := Decode(hdr)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Sensor != "ebpf.proc" {
		t.Errorf("sensor = %q", ev.Sensor)
	}
	if ev.PID != 1234 {
		t.Errorf("pid = %d", ev.PID)
	}
	if ev.Comm != "bash" {
		t.Errorf("comm = %q", ev.Comm)
	}
	if ev.Image != "/usr/bin/bash" {
		t.Errorf("image = %q", ev.Image)
	}
}

func TestDecodeProcScrapeEnvironPreservesSecretClassificationMetadata(t *testing.T) {
	hdr := buildHdr(KindProcScrape, 1234, 1, 1000, "worker")
	var payload bytes.Buffer
	binary.Write(&payload, binary.LittleEndian, uint32(1)) // environ
	binary.Write(&payload, binary.LittleEndian, uint32(0)) // padding
	var path [256]byte
	copy(path[:], "/proc/4321/environ")
	payload.Write(path[:])
	ev, err := Decode(append(hdr, payload.Bytes()...))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Sensor != "ebpf.procscrape" || ev.Tags["proc_scrape"] != "true" || ev.Tags["scrape_kind"] != "environ" || ev.Tags["target_pid"] != "4321" {
		t.Fatalf("decoded proc environ event lost its classifier inputs: sensor=%q tags=%#v", ev.Sensor, ev.Tags)
	}
}

func TestDecodeNetConnectV4(t *testing.T) {
	hdr := buildHdr(KindNetConnect, 999, 1, 1000, "curl")
	var payload bytes.Buffer
	binary.Write(&payload, binary.LittleEndian, uint32(2)) // AF_INET
	addr := [16]byte{}
	addr[12], addr[13], addr[14], addr[15] = 1, 2, 3, 4
	payload.Write(addr[:])
	binary.Write(&payload, binary.LittleEndian, uint16(443))

	ev, err := Decode(append(hdr, payload.Bytes()...))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Tags["dst_ip"] != "1.2.3.4" {
		t.Errorf("dst_ip = %q", ev.Tags["dst_ip"])
	}
	if ev.Tags["dst_port"] != "443" {
		t.Errorf("dst_port = %q", ev.Tags["dst_port"])
	}
	if ev.Tags["outbound"] != "true" {
		t.Errorf("outbound tag missing")
	}
}

func TestDecodeDBQueryEmitsOnlyNormalizedFingerprint(t *testing.T) {
	sql := "SELECT * FROM users WHERE email='user-secret@example.test'"
	command := append([]byte{0x03}, []byte(sql)...)
	packet := make([]byte, 4, 4+len(command))
	packet[0], packet[1], packet[2] = byte(len(command)), byte(len(command)>>8), byte(len(command)>>16)
	packet = append(packet, command...)
	payload := make([]byte, 4, 4+len(packet))
	binary.LittleEndian.PutUint16(payload[0:2], 3306)
	binary.LittleEndian.PutUint16(payload[2:4], uint16(len(packet)))
	payload = append(payload, packet...)
	ev := model.NewEvent("ebpf.db", model.SeverityInfo)
	decodeDBQueryEvent(payload, &ev)
	if ev.Tags["db_verb"] != "SELECT" || ev.Tags["db_object"] != "users" {
		t.Fatalf("missing coarse query semantics: %#v", ev.Tags)
	}
	fingerprint := ev.Tags["db_query_fingerprint"]
	if !strings.HasPrefix(fingerprint, "sql1:") || strings.Contains(fingerprint, "user-secret") {
		t.Fatalf("missing safe normalized fingerprint: %q", fingerprint)
	}
	if _, exists := ev.Tags["db_principal"]; exists {
		t.Fatal("network parser must not claim a database principal")
	}
}

func TestDecodeProcCredUidEscalation(t *testing.T) {
	hdr := buildHdr(KindProcCred, 100, 1, 1000, "exploit")
	var payload bytes.Buffer
	binary.Write(&payload, binary.LittleEndian, uint32(1000)) // old
	binary.Write(&payload, binary.LittleEndian, uint32(0))    // new (root)

	ev, err := Decode(append(hdr, payload.Bytes()...))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Severity != model.SeverityCritical {
		t.Errorf("severity = %v, want critical", ev.Severity)
	}
	if ev.Tags["uid0_transition"] != "true" {
		t.Errorf("uid0_transition tag missing")
	}
}

func TestDecodeMprotectIsCritical(t *testing.T) {
	hdr := buildHdr(KindMprotectRWX, 100, 1, 1000, "evil")
	var payload bytes.Buffer
	binary.Write(&payload, binary.LittleEndian, uint64(0x7fff00000000))
	binary.Write(&payload, binary.LittleEndian, uint32(0x7)) // R|W|X

	ev, err := Decode(append(hdr, payload.Bytes()...))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Severity != model.SeverityCritical {
		t.Errorf("severity = %v, want critical", ev.Severity)
	}
	if !strings.Contains(ev.Tags["mprotect_prot"], "0x7") {
		t.Errorf("mprotect_prot = %q", ev.Tags["mprotect_prot"])
	}
}

func TestDecodeNetConnectWithSrcPort(t *testing.T) {
	hdr := buildHdr(KindNetConnect, 1001, 1, 1000, "curl")
	var payload bytes.Buffer
	binary.Write(&payload, binary.LittleEndian, uint32(2)) // AF_INET
	addr := [16]byte{}
	addr[12], addr[13], addr[14], addr[15] = 8, 8, 8, 8
	payload.Write(addr[:])
	binary.Write(&payload, binary.LittleEndian, uint16(443))   // dport
	binary.Write(&payload, binary.LittleEndian, uint16(49152)) // sport

	ev, err := Decode(append(hdr, payload.Bytes()...))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Tags["dst_ip"] != "8.8.8.8" {
		t.Errorf("dst_ip = %q", ev.Tags["dst_ip"])
	}
	if ev.Tags["src_port"] != "49152" {
		t.Errorf("src_port = %q", ev.Tags["src_port"])
	}
}

func TestDecodeRawSocketAFPacket(t *testing.T) {
	hdr := buildHdr(KindNetRawSock, 777, 1, 0, "tcpdump")
	var payload bytes.Buffer
	binary.Write(&payload, binary.LittleEndian, uint32(17))     // AF_PACKET
	binary.Write(&payload, binary.LittleEndian, uint32(3))      // SOCK_RAW
	binary.Write(&payload, binary.LittleEndian, uint32(0x0003)) // ETH_P_ALL

	ev, err := Decode(append(hdr, payload.Bytes()...))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Sensor != "ebpf.net" {
		t.Errorf("sensor = %q", ev.Sensor)
	}
	if ev.Tags["raw_socket"] != "true" {
		t.Errorf("raw_socket missing: %+v", ev.Tags)
	}
	if ev.Tags["family"] != "packet" {
		t.Errorf("family = %q", ev.Tags["family"])
	}
	if ev.Tags["sock_type_name"] != "raw" {
		t.Errorf("sock_type_name = %q", ev.Tags["sock_type_name"])
	}
	if ev.Severity != model.SeverityWarn {
		t.Errorf("severity = %v, want warn", ev.Severity)
	}
}

func TestDecodeRawSocketInetRaw(t *testing.T) {
	hdr := buildHdr(KindNetRawSock, 888, 1, 0, "nmap")
	var payload bytes.Buffer
	binary.Write(&payload, binary.LittleEndian, uint32(2)) // AF_INET
	binary.Write(&payload, binary.LittleEndian, uint32(3)) // SOCK_RAW
	binary.Write(&payload, binary.LittleEndian, uint32(1)) // IPPROTO_ICMP

	ev, err := Decode(append(hdr, payload.Bytes()...))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Tags["family"] != "inet" {
		t.Errorf("family = %q", ev.Tags["family"])
	}
	if ev.Tags["sock_protocol"] != "1" {
		t.Errorf("protocol = %q", ev.Tags["sock_protocol"])
	}
}

func TestDecodeSSLReadHTTP(t *testing.T) {
	hdr := buildHdr(KindSSLRead, 4321, 1, 1000, "firefox")
	const bufMax = 256
	body := []byte("GET /search?q=test HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n")
	var payload bytes.Buffer
	binary.Write(&payload, binary.LittleEndian, uint32(len(body)))
	buf := make([]byte, bufMax)
	copy(buf, body)
	payload.Write(buf)

	ev, err := Decode(append(hdr, payload.Bytes()...))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Sensor != "ebpf.ssl" {
		t.Errorf("sensor = %q", ev.Sensor)
	}
	if ev.Tags["http_request_line"] == "" {
		t.Errorf("request line missing: %+v", ev.Tags)
	}
	if ev.Tags["http_host"] != "example.com" {
		t.Errorf("host = %q", ev.Tags["http_host"])
	}
}

func TestDecodeSSLReadNonHTTP(t *testing.T) {
	hdr := buildHdr(KindSSLRead, 4321, 1, 1000, "firefox")
	const bufMax = 256
	// Binary payload — should not be flagged as HTTP.
	body := []byte("\x00\x01\x02\x03binary garbage no newline easily")
	var payload bytes.Buffer
	binary.Write(&payload, binary.LittleEndian, uint32(len(body)))
	buf := make([]byte, bufMax)
	copy(buf, body)
	payload.Write(buf)

	ev, _ := Decode(append(hdr, payload.Bytes()...))
	if ev.Tags["http_request_line"] != "" {
		t.Errorf("should not detect HTTP in binary payload; got %q",
			ev.Tags["http_request_line"])
	}
	if ev.Tags["ssl_read"] != "true" {
		t.Errorf("ssl_read tag missing")
	}
}

// TestDecodeBPFSyscallProgLoad guards the 2026-06-15 fix: the bpf()
// decoder must derive the security-relevant boolean tags from the cmd
// number, so ebpf_program_load_unexpected (which gates on bpf_prog_load)
// can fire. Before the fix only the raw bpf_cmd was set and the tag was
// never produced -> dead rule. (The kernel-side cmd-capture bug is fixed
// separately in all.bpf.c and verified by `make ebpf` + live.)
func TestDecodeBPFSyscallProgLoad(t *testing.T) {
	cases := []struct {
		cmd     uint32
		wantTag string
	}{
		{5, "bpf_prog_load"},
		{8, "bpf_prog_attach"},
		{28, "bpf_link_create"},
		{18, "bpf_btf_load"},
		{0, ""}, // BPF_MAP_CREATE — benign, no security tag
	}
	for _, tc := range cases {
		hdr := buildHdr(KindBPFSyscall, 4242, 1, 0, "rootkit")
		var payload bytes.Buffer
		binary.Write(&payload, binary.LittleEndian, tc.cmd)
		ev, err := Decode(append(hdr, payload.Bytes()...))
		if err != nil {
			t.Fatalf("cmd=%d: decode: %v", tc.cmd, err)
		}
		if ev.Tags["bpf_syscall"] != "true" {
			t.Errorf("cmd=%d: bpf_syscall tag missing", tc.cmd)
		}
		if tc.wantTag != "" && ev.Tags[tc.wantTag] != "true" {
			t.Errorf("cmd=%d: expected tag %q=true, tags=%v", tc.cmd, tc.wantTag, ev.Tags)
		}
		if tc.wantTag == "" {
			for _, k := range []string{"bpf_prog_load", "bpf_prog_attach", "bpf_link_create", "bpf_btf_load"} {
				if ev.Tags[k] == "true" {
					t.Errorf("cmd=%d (benign): unexpected tag %q set", tc.cmd, k)
				}
			}
		}
	}
}

// fcgiRecord builds a v1 FastCGI record: 8-byte header + content.
func fcgiRecord(typ byte, reqID uint16, content []byte) []byte {
	h := []byte{1, typ, byte(reqID >> 8), byte(reqID), byte(len(content) >> 8), byte(len(content)), 0, 0}
	return append(h, content...)
}

// buildFCGITestPayload constructs an XH_EV_FCGI_REQUEST payload:
// buf_len(4 LE) | raw PARAMS name-value CONTENT (short-form lengths, no record
// header) — matching what the recv-side capture emits (the content recv that
// follows a PARAMS header).
func buildFCGITestPayload(t *testing.T) []byte {
	t.Helper()
	var params []byte
	add := func(k, v string) {
		params = append(params, byte(len(k)), byte(len(v)))
		params = append(params, []byte(k)...)
		params = append(params, []byte(v)...)
	}
	// Order deterministic so the content is stable.
	add("SCRIPT_FILENAME", "/var/www/site-a/wp-login.php")
	add("REQUEST_METHOD", "POST")
	add("REQUEST_URI", "/wp-login.php")
	add("SERVER_NAME", "site-a.com")
	add("HTTP_HOST", "site-a.com")

	buf := make([]byte, 4+len(params))
	binary.LittleEndian.PutUint32(buf[:4], uint32(len(params)))
	copy(buf[4:], params)
	return buf
}

func TestDecodeFCGIRequest(t *testing.T) {
	payload := buildFCGITestPayload(t)
	ev := model.Event{Tags: map[string]string{}}
	decodeFCGIRequestEvent(&ev, payload)
	if ev.Tags["kind"] != "fcgi_request" {
		t.Fatalf("kind = %q", ev.Tags["kind"])
	}
	if ev.Tags["http_host"] != "site-a.com" || ev.Tags["http_uri"] != "/wp-login.php" {
		t.Errorf("host/uri = %q/%q", ev.Tags["http_host"], ev.Tags["http_uri"])
	}
	if ev.Tags["http_method"] != "POST" {
		t.Errorf("method = %q", ev.Tags["http_method"])
	}
	if ev.Tags["script_filename"] != "/var/www/site-a/wp-login.php" {
		t.Errorf("script = %q", ev.Tags["script_filename"])
	}
	if ev.Tags["fidelity"] != "coarse" {
		t.Error("fcgi_request must be tagged coarse")
	}
}

// TestDecodeFCGIRequestServerNameFallback: when HTTP_HOST is absent, the nginx
// SERVER_NAME vhost is used as the host.
func TestDecodeFCGIRequestServerNameFallback(t *testing.T) {
	var params []byte
	add := func(k, v string) {
		params = append(params, byte(len(k)), byte(len(v)))
		params = append(params, []byte(k)...)
		params = append(params, []byte(v)...)
	}
	add("REQUEST_URI", "/")
	add("SERVER_NAME", "vhost-b.com")
	buf := make([]byte, 4+len(params))
	binary.LittleEndian.PutUint32(buf[:4], uint32(len(params)))
	copy(buf[4:], params)

	ev := model.Event{Tags: map[string]string{}}
	decodeFCGIRequestEvent(&ev, buf)
	if ev.Tags["http_host"] != "vhost-b.com" {
		t.Errorf("http_host = %q, want vhost-b.com (SERVER_NAME fallback)", ev.Tags["http_host"])
	}
}

func TestDecodeFCGIRequestRejectsNonFCGI(t *testing.T) {
	stream := []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	buf := make([]byte, 4+len(stream))
	binary.LittleEndian.PutUint32(buf[:4], uint32(len(stream)))
	copy(buf[4:], stream)
	ev := model.Event{Tags: map[string]string{}}
	decodeFCGIRequestEvent(&ev, buf)
	if ev.Tags["kind"] != "fcgi_request" {
		t.Fatalf("kind = %q", ev.Tags["kind"])
	}
	if ev.Tags["fidelity"] == "coarse" {
		t.Error("plain HTTP must not be classified as a FastCGI request")
	}
	if ev.Tags["http_host"] != "" {
		t.Errorf("unexpected host tag %q", ev.Tags["http_host"])
	}
}

func TestSSLReadStampsRequestID(t *testing.T) {
	ev := model.Event{PID: 4242, Tags: map[string]string{
		"http_host":         "site-a.com",
		"http_request_line": "GET /wp-login.php HTTP/1.1",
	}}
	stampWebRequestID(&ev) // the new helper
	if ev.Tags["request_id"] == "" {
		t.Fatal("request_id not stamped")
	}
	// Stable within an event, distinct across request-lines.
	first := ev.Tags["request_id"]
	ev.Tags["request_id"] = ""
	ev.Tags["http_request_line"] = "GET /other HTTP/1.1"
	stampWebRequestID(&ev)
	if ev.Tags["request_id"] == first {
		t.Error("distinct request-lines must yield distinct request_id")
	}
}

// Client-controlled PARAMS values: SERVER_NAME is the trusted vhost label,
// HTTP_HOST is kept only as a claimed value, the query string is dropped, every
// value is sanitised and bounded, and a kernel truncation flag (bit 31 of
// buf_len) surfaces as params_truncated.
func TestDecodeFCGIRequestSanitisesAndPrefersServerName(t *testing.T) {
	var params []byte
	add := func(k, v string) {
		kl, vl := []byte{byte(len(k))}, []byte{byte(len(v))}
		if len(v) > 127 {
			vl = []byte{byte(len(v)>>24) | 0x80, byte(len(v) >> 16), byte(len(v) >> 8), byte(len(v))}
		}
		params = append(params, kl...)
		params = append(params, vl...)
		params = append(params, k...)
		params = append(params, v...)
	}
	add("SERVER_NAME", "vhost.test")
	add("HTTP_HOST", "evil\x1b[31m.example\x00")
	add("REQUEST_URI", "/p\x07ath?token=SECRET")
	add("REQUEST_METHOD", "GET\n")
	long := make([]byte, 600)
	for i := range long {
		long[i] = 'a'
	}
	add("SCRIPT_FILENAME", string(long))
	buf := make([]byte, 4+len(params))
	binary.LittleEndian.PutUint32(buf[:4], uint32(len(params))|0x80000000)
	copy(buf[4:], params)

	ev := model.Event{Tags: map[string]string{}}
	decodeFCGIRequestEvent(&ev, buf)
	if ev.Tags["http_host"] != "vhost.test" {
		t.Errorf("http_host=%q, want SERVER_NAME", ev.Tags["http_host"])
	}
	if ev.Tags["http_host_claimed"] != "evil.example" {
		t.Errorf("http_host_claimed=%q", ev.Tags["http_host_claimed"])
	}
	if ev.Tags["http_uri"] != "/path" {
		t.Errorf("http_uri=%q (path only, sanitised)", ev.Tags["http_uri"])
	}
	if _, ok := ev.Tags["http_method"]; ok {
		t.Errorf("a malformed method must be dropped: %q", ev.Tags["http_method"])
	}
	if len(ev.Tags["script_filename"]) != 256 {
		t.Errorf("script_filename length %d, want capped at 256", len(ev.Tags["script_filename"]))
	}
	if ev.Tags["params_truncated"] != "true" {
		t.Errorf("params_truncated not surfaced")
	}
}
