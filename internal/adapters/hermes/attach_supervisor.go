package hermes

import (
	"context"
	"time"
)

// DefaultSupervisorPollInterval is the default cadence for supervisor-only
// harness discovery while the observer is unbound.
const DefaultSupervisorPollInterval = 2 * time.Second

// supervisorDiscoveryEnabled reports whether the observer should scan the
// native supervisor for the harness identity while unbound.
func (rt *attachRuntime) supervisorDiscoveryEnabled() bool {
	if rt.cfg.HarnessRef == "" {
		return false
	}
	if rt.cfg.Corroborate != CorroborateRequired && rt.cfg.Corroborate != CorroboratePreferred {
		return false
	}
	_, ok := rt.cfg.Supervisor.(SupervisorPIDReader)
	return ok
}

// supervisorLoop discovers and binds a harness identity from the native
// supervisor while the observer is unbound. It scans once immediately so an
// observer restart while the harness stays up re-attaches without waiting for
// the first tick, then every bounded interval and after exit notifications.
func (rt *attachRuntime) supervisorLoop(ctx context.Context) {
	if !rt.supervisorDiscoveryEnabled() {
		return
	}
	interval := rt.cfg.SupervisorPollInterval
	if interval <= 0 {
		interval = DefaultSupervisorPollInterval
	}
	rt.supervisorScanOnce()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			rt.supervisorScanOnce()
		case <-rt.supervisorWake:
			rt.supervisorScanOnce()
		}
	}
}

// supervisorScanOnce resolves at most one supervisor identity. It is a no-op
// while an identity is bound and fails closed on any unreadable or ambiguous
// supervisor state or failed double start-token verification.
func (rt *attachRuntime) supervisorScanOnce() {
	if !rt.supervisorDiscoveryEnabled() {
		return
	}
	snap := rt.core.snapshot()
	if snap.Bound != nil {
		return
	}
	generation := snap.Generation
	resolver := rt.cfg.Supervisor.(SupervisorPIDReader)
	pid, err := resolver.ResolveHarnessPID(rt.cfg.HarnessRef)
	if err != nil {
		rt.cfg.Logger.Debug("supervisor identity discovery failed", "harness_ref", rt.cfg.HarnessRef, "error", err)
		return
	}
	if pid <= 0 {
		return
	}
	// Capture T0, re-establish the supervisor association with the same pid
	// between the token reads, then capture T1. A process that exits and whose
	// pid is reused before verification can no longer pass both reads after the
	// supervisor has moved to a changed candidate or become unreadable.
	startToken, ok := rt.core.captureShimIdentity(pid)
	if !ok {
		rt.cfg.Logger.Debug("supervisor candidate identity failed verification", "pid", pid, "harness_ref", rt.cfg.HarnessRef)
		return
	}
	resolvedPID, err := resolver.ResolveHarnessPID(rt.cfg.HarnessRef)
	if err != nil {
		rt.cfg.Logger.Debug("supervisor association revalidation failed", "pid", pid, "harness_ref", rt.cfg.HarnessRef, "error", err)
		return
	}
	if resolvedPID != pid {
		rt.cfg.Logger.Debug("supervisor candidate changed during verification", "pid", pid, "resolved_pid", resolvedPID, "harness_ref", rt.cfg.HarnessRef)
		return
	}
	if !rt.core.confirmShimIdentity(pid, startToken) {
		rt.cfg.Logger.Debug("supervisor candidate identity failed verification", "pid", pid, "harness_ref", rt.cfg.HarnessRef)
		return
	}
	now := rt.cfg.Now()
	id := AttachIdentity{PID: pid, StartToken: startToken, StartedAt: now}
	outcome := rt.core.admitSupervisorIfUnboundAtGeneration(id, generation, func() {
		rt.sidecar.attachResetEvents(now, false)
	})
	switch outcome {
	case bindNew, bindReplaced:
		rt.cfg.Logger.Info("harness identity bound from supervisor", "pid", pid, "harness_ref", rt.cfg.HarnessRef)
		rt.core.notifyChange()
	case bindPersistFailed:
		rt.cfg.Logger.Warn("supervisor binding rejected because observer state could not be persisted", "pid", pid)
	case bindInvalidState:
		rt.cfg.Logger.Error("supervisor binding rejected because observer state has an invalid persisted started_at", "pid", pid)
	}
}
