package connstate

import "testing"

// A pid none of whose rows carries a TLS hint (every refused connect of a flood)
// must not be scanned per event at all.
func TestHintlessPidIsNotScanned(t *testing.T) {
	tab := New(0)
	fillPID(tab, 7, 256)
	before := tab.scanned.Load()
	for i := 0; i < 100; i++ {
		_ = tab.SNIForDst(7, "10.1.0.200", 443)
		_ = tab.ALPNForDst(7, "10.1.0.200", 443)
	}
	if n := tab.scanned.Load() - before; n != 0 {
		t.Fatalf("scanned %d rows of a pid with no SNI/ALPN", n)
	}
	// once a row has a hint the scan runs and finds it
	tup := mkTuple("10.0.0.5", 20200, "10.1.0.200", 443)
	tab.AttachALPN(tup, "h2")
	tab.AttachSNI(tup, "x.example")
	if got := tab.ALPNForDst(7, "10.1.0.200", 443); got != "h2" {
		t.Fatalf("alpn=%q", got)
	}
	if got := tab.SNIForDst(7, "10.1.0.200", 443); got != "x.example" {
		t.Fatalf("sni=%q", got)
	}
}
