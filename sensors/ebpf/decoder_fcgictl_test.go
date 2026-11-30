package ebpf

import (
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

func TestDecodeFCGICtl(t *testing.T) {
	cases := []struct {
		name string
		b    []byte
		ctl  string
		id   string
		keep string
	}{
		// rec_type, dir, request_id LE, flags, have_flags, pad
		{"begin keepconn", []byte{1, 0, 7, 0, 1, 1, 0, 0}, "begin", "7", "true"},
		{"begin no flags known", []byte{1, 0, 1, 0, 0, 0, 0, 0}, "begin", "1", ""},
		{"begin close", []byte{1, 0, 1, 0, 0, 1, 0, 0}, "begin", "1", "false"},
		{"end", []byte{3, 1, 0x34, 0x12, 0, 0, 0, 0}, "end", "4660", ""},
	}
	for _, c := range cases {
		ev := model.NewEvent("ebpf", model.SeverityInfo)
		decodeFCGICtlEvent(&ev, c.b)
		if ev.Tags["kind"] != "fcgi_ctl" || ev.Tags["fcgi_ctl"] != c.ctl || ev.Tags["fcgi_request_id"] != c.id || ev.Tags["fcgi_keep_conn"] != c.keep {
			t.Errorf("%s: %v", c.name, ev.Tags)
		}
	}
	ev := model.NewEvent("ebpf", model.SeverityInfo)
	decodeFCGICtlEvent(&ev, []byte{9, 0, 1, 0, 0, 0, 0, 0})
	if ev.Tags["fcgi_ctl"] != "" {
		t.Error("unknown record type must not produce a marker")
	}
	decodeFCGICtlEvent(&ev, []byte{1, 0})
}
