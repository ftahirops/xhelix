package baseline

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"time"
)

const (
	databaseFastJournalBytes = 8 << 20
	databaseFastRecordBytes  = 16 << 10
)

var errDatabaseFastJournalFull = errors.New("database-volume fast journal byte cap reached")

type databaseFastJournalRecord struct {
	Sequence     uint64
	OperationID  string
	At           time.Time
	EventAt      time.Time
	Observations []databaseFastObservation `json:",omitempty"`
	Checksum     string
}

func fastJournalChecksum(record databaseFastJournalRecord) string {
	record.Checksum = ""
	raw, _ := json.Marshal(record)
	sum := sha256.Sum256(append([]byte("xhelix.database-volume.fast-journal.v1\x00"), raw...))
	return hex.EncodeToString(sum[:])
}

func (d *DatabaseVolumeDetector) replayFastJournalLocked(now time.Time) error {
	raw, err := readDatabaseFastJournal(d.cfg.Path + ".fastlog")
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return nil
	}
	if d.state.Revision == 0 {
		return fmt.Errorf("fast journal exists without a committed base checkpoint")
	}
	if raw[len(raw)-1] != '\n' {
		return fmt.Errorf("truncated database-volume fast journal")
	}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 4096), databaseFastRecordBytes)
	lastSequence := uint64(0)
	for scanner.Scan() {
		line := append([]byte(nil), scanner.Bytes()...)
		if len(line) == 0 {
			return fmt.Errorf("empty database-volume fast journal record")
		}
		var record databaseFastJournalRecord
		decoder := json.NewDecoder(bytes.NewReader(line))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&record); err != nil {
			return fmt.Errorf("decode database-volume fast journal: %w", err)
		}
		var extra any
		if err := decoder.Decode(&extra); err != io.EOF {
			return fmt.Errorf("trailing database-volume fast journal data")
		}
		if err := validateFastJournalRecord(record); err != nil {
			return err
		}
		if lastSequence != 0 && record.Sequence != lastSequence+1 {
			return fmt.Errorf("database-volume fast journal sequence gap")
		}
		lastSequence = record.Sequence
		if record.Sequence <= d.state.FastSequence {
			continue
		}
		if record.Sequence != d.state.FastSequence+1 {
			return fmt.Errorf("database-volume fast journal does not continue checkpoint sequence")
		}
		if _, duplicate := d.state.FastSeen[record.OperationID]; duplicate {
			return fmt.Errorf("duplicate operation in database-volume fast journal")
		}
		for _, observation := range record.Observations {
			track := d.state.Tracks[observation.TrackKey]
			if track == nil || track.Metric != observation.Metric {
				return fmt.Errorf("database-volume fast journal references unknown track")
			}
			fast := d.state.FastTracks[observation.TrackKey]
			if fast == nil {
				fast = &databaseFastTrack{}
			}
			fast.Observations = append(fast.Observations, observation)
			if fast.LastEvent.Before(observation.At) {
				fast.LastEvent = observation.At
			}
			d.state.FastTracks[observation.TrackKey] = fast
		}
		d.state.FastSeen[record.OperationID] = record.At
		d.state.FastSequence = record.Sequence
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read database-volume fast journal: %w", err)
	}
	cutoff := now.Add(-databaseFastRetention)
	for id, at := range d.state.FastSeen {
		if at.Before(cutoff) {
			delete(d.state.FastSeen, id)
		}
	}
	for key, fast := range d.state.FastTracks {
		kept := fast.Observations[:0]
		for _, observation := range fast.Observations {
			if !observation.At.Before(cutoff) {
				kept = append(kept, observation)
			}
		}
		fast.Observations = kept
		if len(kept) == 0 {
			delete(d.state.FastTracks, key)
		}
	}
	if len(d.state.FastSeen) > databaseFastSeenCap || countFastObservations(d.state.FastTracks) > databaseFastObservationCap {
		return fmt.Errorf("replayed database-volume fast journal exceeds state caps")
	}
	d.fastTracks = cloneFastTracks(d.state.FastTracks)
	d.fastObservationCount = countFastObservations(d.fastTracks)
	d.fastSeen = cloneFastSeen(d.state.FastSeen)
	d.fastSequence = d.state.FastSequence
	d.fastSeenOrder = d.fastSeenOrder[:0]
	for id, at := range d.fastSeen {
		d.fastSeenOrder = append(d.fastSeenOrder, databaseFastSeen{ID: id, At: at})
	}
	sortDatabaseFastSeen(d.fastSeenOrder)
	d.state.Digest = databaseStateDigest(d.state)
	return nil
}

func validateFastJournalRecord(record databaseFastJournalRecord) error {
	if record.Sequence == 0 || !validFastOperationID(record.OperationID) || record.At.IsZero() || record.EventAt.IsZero() || len(record.Observations) > 4 || record.Checksum != fastJournalChecksum(record) {
		return fmt.Errorf("invalid database-volume fast journal record")
	}
	for _, observation := range record.Observations {
		if observation.At.IsZero() || !observation.At.Equal(record.EventAt) || observation.TrackKey == "" || len(observation.TrackKey) > 128 || observation.Metric != "rows" && observation.Metric != "bytes" {
			return fmt.Errorf("invalid database-volume fast journal observation")
		}
	}
	return nil
}

func (d *DatabaseVolumeDetector) appendFastJournalLocked(record databaseFastJournalRecord) (bool, error) {
	if d.fastJournalWriter != nil {
		return d.fastJournalWriter(d.cfg.Path+".fastlog", marshalFastJournalRecord(record), databaseFastJournalBytes)
	}
	return appendDatabaseFastJournal(d.cfg.Path+".fastlog", marshalFastJournalRecord(record), databaseFastJournalBytes)
}

func marshalFastJournalRecord(record databaseFastJournalRecord) []byte {
	record.Checksum = fastJournalChecksum(record)
	raw, _ := json.Marshal(record)
	return append(raw, '\n')
}

func (d *DatabaseVolumeDetector) resetFastJournalLocked() error {
	if d.fastJournalReset != nil {
		return d.fastJournalReset(d.cfg.Path + ".fastlog")
	}
	return resetDatabaseFastJournal(d.cfg.Path + ".fastlog")
}

func sortDatabaseFastSeen(items []databaseFastSeen) {
	sort.Slice(items, func(i, j int) bool { return items[i].At.Before(items[j].At) })
}
