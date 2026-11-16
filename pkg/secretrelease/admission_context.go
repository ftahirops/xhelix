package secretrelease

import (
	"context"
	"time"
)

// admissionContext preserves both authorities. Err checks the policy directly:
// an AfterFunc wakeup alone has a scheduling gap after policy cancellation.
type admissionContext struct {
	context.Context
	caller, policy context.Context
}

func (c admissionContext) Err() error {
	for _, parent := range []context.Context{c.caller, c.policy} {
		if err := parent.Err(); err != nil {
			return err
		}
		if deadline, ok := parent.Deadline(); ok && !time.Now().Before(deadline) {
			return context.DeadlineExceeded
		}
	}
	return c.Context.Err()
}

// intersectAdmission retains caller values and the earlier deadline. The policy
// cannot replace a canceled caller with Background. Cancellation also wakes
// context-aware durable IO and transport writes; callers join owned IO separately.
func intersectAdmission(caller, policy context.Context) (context.Context, context.CancelFunc) {
	var joined context.Context
	var cancel context.CancelFunc
	if deadline, ok := policy.Deadline(); ok {
		joined, cancel = context.WithDeadline(caller, deadline)
	} else {
		joined, cancel = context.WithCancel(caller)
	}
	stop := context.AfterFunc(policy, cancel)
	return admissionContext{joined, caller, policy}, func() {
		stop()
		cancel()
	}
}
