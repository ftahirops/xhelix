package ebpf

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestVersionedProcessIdentityKeepsLegacyPayloadOffsets(t *testing.T) {
	legacy := buildHdr(KindNetConnect, 1234, 1, 33, "nginx")
	var payload bytes.Buffer
	binary.Write(&payload, binary.LittleEndian, uint32(2))
	payload.Write(make([]byte, 12))
	payload.Write([]byte{203, 0, 113, 9})
	binary.Write(&payload, binary.LittleEndian, uint16(443))
	old, err := Decode(append(append([]byte{}, legacy...), payload.Bytes()...))
	if err != nil {
		t.Fatal(err)
	}
	if old.KernelIdentity != nil {
		t.Fatal("legacy PID-only event claims generation identity")
	}
	modern := append([]byte{}, legacy...)
	binary.LittleEndian.PutUint32(modern[8:12], uint32(KindNetConnect)|1<<31)
	var ext bytes.Buffer
	binary.Write(&ext, binary.LittleEndian, uint64(123456))
	binary.Write(&ext, binary.LittleEndian, uint64(987654))
	modern = append(modern, ext.Bytes()...)
	modern = append(modern, payload.Bytes()...)
	ev, err := Decode(modern)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Tags["dst_ip"] != old.Tags["dst_ip"] || ev.Tags["dst_port"] != old.Tags["dst_port"] || ev.Sensor != old.Sensor {
		t.Fatal("versioned header corrupted event payload")
	}
	if ev.KernelIdentity == nil || ev.KernelIdentity.StartBootNS != 123456 || ev.KernelIdentity.EventBootNS != 987654 {
		t.Fatal("kernel generation lost")
	}
	if ev.KernelIdentity.Observed || ev.KernelIdentity.BootID != "" {
		t.Fatal("pure decoder invented backend authentication/boot identity")
	}
	if _, err := Decode(modern[:hdrSize+8]); err == nil {
		t.Fatal("truncated identity header accepted")
	}
}

func TestProcessExitIsDeliveredToTheExitPipeline(t *testing.T) {
	e, err := Decode(buildHdr(KindProcExit, 1234, 1, 33, "nginx"))
	if err != nil {
		t.Fatal(err)
	}
	if e.Sensor != "ebpf.exit" || e.Tags["kind"] != "proc_exit" {
		t.Fatal("process exit cannot retire stale process attribution")
	}
}
