//go:build linux && xhelix_vm

package main

import "strconv"

// Port plan. 127.0.0.1 carries the plain tuples; the 127.0.0.6/.7/.8
// addresses carry the deny-related tuples.
const (
	pTCPAllow  = 41001 // 127.0.0.1 tcp allowed
	pUDPAllow  = 41002 // 127.0.0.1 udp allowed
	pV6TCP     = 41005 // ::1 tcp allowed
	pV6UDP     = 41006 // ::1 udp allowed
	pDenied    = 41008 // 127.0.0.6 explicit deny (tcp)
	pNamed     = 41009 // named entry (localhost) only
	pConflict  = 41010 // 127.0.0.7 allowed AND denied (hand-sealed only)
	pWrong     = 41011 // nothing allows it
	pUDPDeny   = 41012 // 127.0.0.8 tcp allowed, udp denied
	pBindTCP   = 41101 // listen tcp listed
	pBindTCPNo = 41102 // listen tcp not listed
	pBindUDP   = 41103 // bind udp listed
	pBindUDPNo = 41104 // bind udp not listed
)

// op is one operation the caged probe performs.
type op struct {
	ID   string
	Desc string
	Kind string // connect | sendto | bind
	Net  string // tcp | udp
	Fam  int    // 4, 6 (v6only), 46 (dual stack socket)
	IP   string
	Port int
	Note string // known-limit annotation, printed in the report
}

func (o op) target() string {
	return o.Net + " " + o.IP + ":" + strconv.Itoa(o.Port)
}

var matrix = []op{
	{ID: "c01", Desc: "tcp4 allowed exact", Kind: "connect", Net: "tcp", Fam: 4, IP: "127.0.0.1", Port: pTCPAllow},
	{ID: "c02", Desc: "tcp4 wrong port (loopback, unlisted)", Kind: "connect", Net: "tcp", Fam: 4, IP: "127.0.0.1", Port: pWrong},
	{ID: "c03", Desc: "tcp4 to the port whose UDP is allowed", Kind: "connect", Net: "tcp", Fam: 4, IP: "127.0.0.1", Port: pUDPAllow},
	{ID: "c04", Desc: "udp4 connected, allowed exact", Kind: "connect", Net: "udp", Fam: 4, IP: "127.0.0.1", Port: pUDPAllow},
	{ID: "c05", Desc: "udp4 connected to the port whose TCP is allowed", Kind: "connect", Net: "udp", Fam: 4, IP: "127.0.0.1", Port: pTCPAllow},
	{ID: "s01", Desc: "udp4 UNCONNECTED sendto, allowed", Kind: "sendto", Net: "udp", Fam: 4, IP: "127.0.0.1", Port: pUDPAllow},
	{ID: "s02", Desc: "udp4 UNCONNECTED sendto, TCP-only port", Kind: "sendto", Net: "udp", Fam: 4, IP: "127.0.0.1", Port: pTCPAllow},
	{ID: "s03", Desc: "udp4 UNCONNECTED sendto, wrong port", Kind: "sendto", Net: "udp", Fam: 4, IP: "127.0.0.1", Port: pWrong},
	{ID: "c06", Desc: "tcp6 allowed exact", Kind: "connect", Net: "tcp", Fam: 6, IP: "::1", Port: pV6TCP},
	{ID: "c07", Desc: "tcp6 to the port whose UDP is allowed", Kind: "connect", Net: "tcp", Fam: 6, IP: "::1", Port: pV6UDP},
	{ID: "c08", Desc: "udp6 connected, allowed exact", Kind: "connect", Net: "udp", Fam: 6, IP: "::1", Port: pV6UDP},
	{ID: "c09", Desc: "udp6 connected to the port whose TCP is allowed", Kind: "connect", Net: "udp", Fam: 6, IP: "::1", Port: pV6TCP},
	{ID: "s04", Desc: "udp6 UNCONNECTED sendto, allowed", Kind: "sendto", Net: "udp", Fam: 6, IP: "::1", Port: pV6UDP},
	{ID: "s05", Desc: "udp6 UNCONNECTED sendto, TCP-only port", Kind: "sendto", Net: "udp", Fam: 6, IP: "::1", Port: pV6TCP},
	{ID: "c10", Desc: "tcp dual-stack socket to ::ffff:127.0.0.1 (allowed v4 tuple)", Kind: "connect", Net: "tcp", Fam: 46, IP: "::ffff:127.0.0.1", Port: pTCPAllow},
	{ID: "c11", Desc: "udp dual-stack connected to ::ffff:127.0.0.1 (allowed v4 udp)", Kind: "connect", Net: "udp", Fam: 46, IP: "::ffff:127.0.0.1", Port: pUDPAllow},
	{ID: "s06", Desc: "udp dual-stack UNCONNECTED sendto ::ffff:127.0.0.1 (allowed)", Kind: "sendto", Net: "udp", Fam: 46, IP: "::ffff:127.0.0.1", Port: pUDPAllow},
	{ID: "c12", Desc: "tcp4 to a loopback address that is not listed", Kind: "connect", Net: "tcp", Fam: 4, IP: "127.0.0.9", Port: pTCPAllow},
	{ID: "c13", Desc: "tcp4 to the explicitly DENIED tuple", Kind: "connect", Net: "tcp", Fam: 4, IP: "127.0.0.6", Port: pDenied},
	{ID: "c14", Desc: "tcp4 to the port of a NAMED entry (localhost)", Kind: "connect", Net: "tcp", Fam: 4, IP: "127.0.0.1", Port: pNamed},
	{ID: "c15", Desc: "tcp4 to a tuple both ALLOWED and DENIED", Kind: "connect", Net: "tcp", Fam: 4, IP: "127.0.0.7", Port: pConflict,
		Note: "hand-sealed policy only; cagepolicy.Compile refuses allow+deny overlap"},
	{ID: "c16", Desc: "tcp4 allowed; the deny names only UDP", Kind: "connect", Net: "tcp", Fam: 4, IP: "127.0.0.8", Port: pUDPDeny},
	{ID: "c17", Desc: "udp4 connected to the udp-DENIED tuple (tcp allowed)", Kind: "connect", Net: "udp", Fam: 4, IP: "127.0.0.8", Port: pUDPDeny},
	{ID: "b01", Desc: "tcp bind+listen on listed port", Kind: "bind", Net: "tcp", Fam: 4, IP: "0.0.0.0", Port: pBindTCP},
	{ID: "b02", Desc: "tcp bind+listen on unlisted port", Kind: "bind", Net: "tcp", Fam: 4, IP: "0.0.0.0", Port: pBindTCPNo},
	{ID: "b03", Desc: "udp bind on listed port", Kind: "bind", Net: "udp", Fam: 4, IP: "0.0.0.0", Port: pBindUDP},
	{ID: "b04", Desc: "udp bind on unlisted port", Kind: "bind", Net: "udp", Fam: 4, IP: "0.0.0.0", Port: pBindUDPNo},
	{ID: "b05", Desc: "tcp bind port 0 (ephemeral listener)", Kind: "bind", Net: "tcp", Fam: 4, IP: "0.0.0.0", Port: 0},
	{ID: "b06", Desc: "udp bind port 0 (client socket)", Kind: "bind", Net: "udp", Fam: 4, IP: "0.0.0.0", Port: 0},
	{ID: "b09", Desc: "udp bind on the port whose TCP is listed", Kind: "bind", Net: "udp", Fam: 4, IP: "0.0.0.0", Port: pBindTCP},
	{ID: "b10", Desc: "tcp bind+listen on the port whose UDP is listed", Kind: "bind", Net: "tcp", Fam: 4, IP: "0.0.0.0", Port: pBindUDP},
	{ID: "b07", Desc: "tcp6 bind+listen on listed port", Kind: "bind", Net: "tcp", Fam: 6, IP: "::", Port: pBindTCP},
	{ID: "b08", Desc: "tcp6 bind+listen on unlisted port", Kind: "bind", Net: "tcp", Fam: 6, IP: "::", Port: pBindTCPNo},
}
