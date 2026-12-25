//go:build !windows

package chain

import (
	"fmt"
	"log/syslog"
)

// SyslogAnchor returns a Chain.Anchor that writes "xhelix-chain-head id=N hash=H"
// to the local syslog. Forward that stream off-host; xhelix-verify
// --expect-head N:H then proves the chain still contains that batch.
func SyslogAnchor(tag string) (func(FinalizedBatch), error) {
	w, err := syslog.New(syslog.LOG_AUTH|syslog.LOG_NOTICE, tag)
	if err != nil {
		return nil, err
	}
	return func(b FinalizedBatch) {
		_ = w.Notice(fmt.Sprintf("xhelix-chain-head id=%d hash=%x", b.Header.BatchID, b.Hash))
	}, nil
}
