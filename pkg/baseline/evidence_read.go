package baseline

import (
	"errors"
	"io"
	"os"
)

const maxEvidenceFileBytes int64 = 64 << 20

var errEvidenceReadBudget = errors.New("baseline evidence read budget exceeded")

// evidenceBudgetReader probes one byte past the limit so truncation cannot be
// mistaken for a clean EOF. The limit applies even if an open file grows.
type evidenceBudgetReader struct {
	source    io.Reader
	remaining int64
	exceeded  bool
}

func (r *evidenceBudgetReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.exceeded {
		return 0, errEvidenceReadBudget
	}
	if int64(len(p)) > r.remaining+1 {
		p = p[:r.remaining+1]
	}
	n, err := r.source.Read(p)
	if int64(n) > r.remaining {
		allowed := int(r.remaining)
		r.remaining = 0
		r.exceeded = true
		return allowed, errEvidenceReadBudget
	}
	r.remaining -= int64(n)
	return n, err
}
func boundedEvidenceReader(r io.Reader, limit int64) io.Reader {
	if limit < 0 {
		return &evidenceBudgetReader{source: r, exceeded: true}
	}
	return &evidenceBudgetReader{source: r, remaining: limit}
}

// evidenceFile owns one validated readable descriptor. File names are diagnostic
// labels; subsequent reads never resolve the history pathname again.
type evidenceFile struct {
	file   *os.File
	reader io.Reader
}

func (f *evidenceFile) Read(p []byte) (int, error) { return f.reader.Read(p) }
func (f *evidenceFile) Close() error               { return f.file.Close() }
func (f *evidenceFile) Stat() (os.FileInfo, error) { return f.file.Stat() }
func (f *evidenceFile) Name() string               { return f.file.Name() }
