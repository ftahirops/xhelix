package connstate

// AttachClientHello stamps a TLS ClientHello's SNI/ALPN on the row of the
// flow it belongs to and reports whether that row exists. Unlike AttachSNI
// it never falls back to "any row with the same destination": the row is the
// exact tuple, or the sending process's own still-unbound connect row for the
// same peer (the connect() hook creates rows with local port 0 before the
// full tuple is known), so a ClientHello is never written onto another
// process's or another connection's row. O(1): safe to call for every waiting
// ClientHello on every retry.
func (t *Table) AttachClientHello(pid uint32, tup Tuple, sni, alpn string) bool {
	// A miss (the common case for a waiting hello) takes only the read lock.
	t.mu.RLock()
	found := t.helloRowLocked(pid, tup) != nil
	t.mu.RUnlock()
	if !found {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	c := t.helloRowLocked(pid, tup)
	if c == nil {
		return false
	}
	if sni != "" && c.SNI == "" {
		c.SNI = sni
		t.markTLSLocked(c.PID, tlsSNI)
	}
	if alpn != "" && c.ALPN == "" {
		c.ALPN = alpn
		t.markTLSLocked(c.PID, tlsALPN)
	}
	return true
}

func (t *Table) helloRowLocked(pid uint32, tup Tuple) *Conn {
	if c := t.conns[tup]; c != nil {
		return c
	}
	if pid != 0 {
		if u := t.unbound[unboundKey{pid, tup.DstAddr, tup.DstPort}]; u != nil && u.Tuple.SrcPort == 0 && !isTerminal(u.State) {
			return u
		}
	}
	return nil
}
