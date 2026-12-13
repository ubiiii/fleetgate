package server

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/ubiiii/fleetgate/internal/audit"
	"github.com/ubiiii/fleetgate/internal/rollout"
	"github.com/ubiiii/fleetgate/internal/store"
)

// stageStats counts outcomes for the current stage's cohort.
//
// The cohort is the online devices (heartbeat within PresenceWindow) whose
// bucket falls inside the stage percentage. Offline devices are left out so
// that one powered-off camera cannot stall a rollout forever; they are
// offered the update when they come back while the rollout is active.
//
// This scans the tenant's devices on each call: O(devices) per report. That
// is fine for the fleet sizes this project is tested with; at larger scale
// cohort membership and counters would be materialized per stage.
func (s *Server) stageStats(ctx context.Context, ro store.Rollout) (rollout.StageStats, error) {
	devs, err := s.st.ListDevices(ctx, ro.TenantID)
	if err != nil {
		return rollout.StageStats{}, err
	}
	reps, err := s.st.ListRolloutReports(ctx, ro.TenantID, ro.ID)
	if err != nil {
		return rollout.StageStats{}, err
	}
	byDevice := make(map[string]store.RolloutReport, len(reps))
	for _, r := range reps {
		byDevice[r.DeviceID] = r
	}
	pct := ro.Stages[ro.CurrentStage]
	now := s.now()
	var st rollout.StageStats
	for _, d := range devs {
		if d.RevokedAt != nil || !rollout.InCohort(rollout.Bucket(ro.ID, d.ID), pct) {
			continue
		}
		if d.LastSeenAt == nil || now.Sub(*d.LastSeenAt) > s.cfg.PresenceWindow {
			continue
		}
		st.Cohort++
		if rep, ok := byDevice[d.ID]; ok {
			if rep.Success {
				st.Succeeded++
			} else {
				st.Failed++
			}
		} else if d.FirmwareVersion == ro.FirmwareVersion {
			// Already running the target version (e.g. enrolled with it).
			st.Succeeded++
		}
	}
	return st, nil
}

// evaluateRollout applies the halt/advance policy until the rollout needs
// to wait for more reports. Concurrent evaluations (many devices reporting
// at once, possibly on different replicas) are safe: state changes are
// compare-and-swap, and a loser simply re-reads and re-evaluates.
func (s *Server) evaluateRollout(ctx context.Context, tenantID, id string) error {
	for range 16 {
		ro, err := s.st.GetRollout(ctx, tenantID, id)
		if err != nil {
			return err
		}
		if ro.Status != store.RolloutActive {
			return nil
		}
		stats, err := s.stageStats(ctx, ro)
		if err != nil {
			return err
		}
		pol := rollout.Policy{FailureThreshold: ro.FailureThreshold, MinReports: ro.MinReports}
		dec := rollout.Evaluate(pol, stats, ro.CurrentStage, len(ro.Stages))

		toStage, toStatus, reason := ro.CurrentStage, ro.Status, ""
		switch dec {
		case rollout.Wait:
			return nil
		case rollout.Halt:
			toStatus = store.RolloutHalted
			reason = fmt.Sprintf("stage %d (%d%%): %d of %d reporting devices failed, threshold %.0f%%",
				ro.CurrentStage, ro.Stages[ro.CurrentStage], stats.Failed, stats.Failed+stats.Succeeded, ro.FailureThreshold*100)
		case rollout.Complete:
			toStatus = store.RolloutCompleted
			reason = "all stages succeeded"
		case rollout.Advance:
			toStage++
		}
		err = s.st.UpdateRolloutState(ctx, tenantID, id, ro.CurrentStage, ro.Status, toStage, toStatus, reason, s.now().UTC())
		if errors.Is(err, store.ErrConflict) {
			continue // someone else moved it; re-evaluate from fresh state
		}
		if err != nil {
			return err
		}
		_ = s.auditAppend(ctx, audit.Entry{TenantID: tenantID, Actor: "fleetd", ActorRole: "system",
			Action: "rollout." + dec.String(), Resource: id, Details: map[string]string{
				"stage": strconv.Itoa(toStage), "status": toStatus, "reason": reason,
				"cohort": strconv.Itoa(stats.Cohort), "succeeded": strconv.Itoa(stats.Succeeded), "failed": strconv.Itoa(stats.Failed)}})
		s.log.Info("rollout state change", "tenant", tenantID, "rollout", id, "decision", dec.String(), "stage", toStage, "reason", reason)
		if toStatus != store.RolloutActive {
			return nil
		}
	}
	return errors.New("rollout evaluation did not converge")
}
