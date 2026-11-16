package baseline

import (
	"context"
	"fmt"
	"time"
)

// WithIncidentAdmission keeps incident mutations serialized with a synchronous
// sensitive action. It only proves absence of a matching retained restriction;
// independent identity, permission, health and confinement gates remain required.
// The action must honor ctx, must not retain the callback, and must not re-enter
// this scorer. A subsequently opened incident cannot recall delivered bytes.
func (s *Scorer) WithIncidentAdmission(ctx context.Context, subject *Subject, action func(context.Context) error) error {
	if action == nil {
		return fmt.Errorf("explicit incident action required")
	}
	return s.WithIncidentAdmissionState(ctx, subject, func(admitted context.Context, _ IncidentState) error {
		return action(admitted)
	})
}

// WithIncidentAdmissionState supplies detached freshly read retained history
// under the same local and cross-writer custody as the synchronous action. The
// callback may inspect this snapshot but must not call any scorer method. A
// released baseline record can still require independent downstream recovery.
func (s *Scorer) WithIncidentAdmissionState(ctx context.Context, subject *Subject, action func(context.Context, IncidentState) error) error {
	if s == nil || ctx == nil || action == nil || subject == nil || subject.Organization == "" || subject.Tenant == "" || subject.Application == "" {
		return fmt.Errorf("explicit scoped incident admission required")
	}
	// Unlike Mutex.Lock, admission waiting consumes the caller's deadline.
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for !s.mu.TryLock() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	// The in-process mutex alone cannot serialize another scorer/process. Take
	// the same nonblocking writer lock as incident mutations, then read the
	// retained checkpoint afresh and keep custody throughout the action. Busy
	// custody denies this admission; it is not an accepted external mutation.
	unlock, err := lockIncidentStore(s.cfg.BaselineDir)
	if err != nil {
		return fmt.Errorf("incident admission custody unavailable: %w", err)
	}
	defer unlock()
	if err := s.loadIncidentsLocked(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	at := time.Now().UTC()
	if err := s.learningIntervalAllowedLocked(subject, at, at.Add(time.Nanosecond)); err != nil {
		return err
	}
	state := s.incidents
	state.Records = make([]LearningIncident, len(s.incidents.Records))
	for i, record := range s.incidents.Records {
		state.Records[i] = cloneLearningIncident(record)
	}
	return action(ctx, state)
}
