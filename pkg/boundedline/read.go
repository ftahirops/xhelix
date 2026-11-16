// Package boundedline provides bounded, delimiter-based reads for append-only
// text streams. Callers retain partial data across EOF polls and reset their
// bufio.Reader after EOF when the underlying source may grow.
package boundedline

import (
	"bufio"
	"errors"
)

// Read returns one newline-terminated record. It retains at most maxBytes,
// drains oversized records through the delimiter, and carries partial bytes
// and discard state across EOF polls. oversized is true only on the call that
// first crosses the limit, so the caller can count one loss per record.
func Read(r *bufio.Reader, pending []byte, discarding bool, maxBytes int) (line []byte, complete, nextDiscarding, oversized bool, err error) {
	if r == nil || maxBytes <= 0 || len(pending) > maxBytes {
		return nil, false, discarding, false, errors.New("boundedline: invalid reader or record limit")
	}
	line = pending
	for {
		part, readErr := r.ReadSlice('\n')
		if !discarding {
			if len(part) > maxBytes-len(line) {
				discarding = true
				oversized = true
				line = nil
			} else {
				line = append(line, part...)
			}
		}
		if readErr == bufio.ErrBufferFull {
			continue
		}
		if readErr != nil {
			return line, false, discarding, oversized, readErr
		}
		return line, true, false, oversized, nil
	}
}
