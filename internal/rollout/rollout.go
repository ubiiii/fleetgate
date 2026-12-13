// Package rollout implements staged firmware rollout decisions: which
// devices are in which stage, and when a stage should advance or halt.
//
// Bucketing is deterministic: a device's bucket depends only on the rollout
// ID and device ID. Ramping from 10% to 50% therefore keeps the original 10%
// in the cohort (buckets only ever get added), and every fleetd replica
// computes the same answer without coordination.
package rollout

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// Buckets is the bucket resolution: 10000 buckets = 0.01% granularity.
const Buckets = 10000

// Bucket returns the device's bucket in [0, Buckets) for a rollout.
//
// Hashing (rolloutID, deviceID) rather than deviceID alone means a device
// that is always first in one rollout is not always first in every rollout,
// so canary risk is spread across the fleet.
func Bucket(rolloutID, deviceID string) int {
	h := sha256.Sum256([]byte(rolloutID + "\x00" + deviceID))
	return int(binary.BigEndian.Uint64(h[:8]) % Buckets)
}

// InCohort reports whether a device in the given bucket is included at the
// given stage percentage.
func InCohort(bucket, percent int) bool {
	return bucket < percent*(Buckets/100)
}

// ValidateStages checks a stage plan: strictly increasing percentages in
// (0, 100], ending at 100.
func ValidateStages(stages []int) error {
	if len(stages) == 0 {
		return errors.New("rollout: at least one stage is required")
	}
	prev := 0
	for _, p := range stages {
		if p <= prev || p > 100 {
			return fmt.Errorf("rollout: stages must be strictly increasing percentages in (0,100], got %v", stages)
		}
		prev = p
	}
	if prev != 100 {
		return fmt.Errorf("rollout: last stage must be 100%%, got %d%%", prev)
	}
	return nil
}

// Policy is the halt/advance policy for a rollout.
type Policy struct {
	// FailureThreshold is the maximum tolerated failure rate in a stage,
	// e.g. 0.2. The stage halts when failed/reported exceeds it.
	FailureThreshold float64
	// MinReports is how many reports a stage needs before the failure rate
	// is trusted (so one early failure in a large stage does not halt it).
	// If the cohort is smaller than MinReports, the cohort size is used.
	MinReports int
}

// Validate checks policy bounds.
func (p Policy) Validate() error {
	if p.FailureThreshold < 0 || p.FailureThreshold >= 1 {
		return fmt.Errorf("rollout: failure threshold must be in [0,1), got %v", p.FailureThreshold)
	}
	if p.MinReports < 1 {
		return fmt.Errorf("rollout: min reports must be >= 1, got %d", p.MinReports)
	}
	return nil
}

// StageStats summarizes device outcomes in the current stage's cohort.
type StageStats struct {
	Cohort    int // devices in the cohort at this stage's percentage
	Succeeded int // reported success (or already on the target version)
	Failed    int // reported failure
}

// Decision is what to do with the rollout after looking at the stats.
type Decision int

const (
	// Wait for more reports.
	Wait Decision = iota
	// Advance to the next stage.
	Advance
	// Complete: the final stage is done.
	Complete
	// Halt: failure rate exceeded the threshold.
	Halt
)

func (d Decision) String() string {
	return [...]string{"wait", "advance", "complete", "halt"}[d]
}

// Evaluate decides the next step for a rollout at stage index `stage` of
// `numStages`.
//
// Halting is checked first and wins: a stage with too many failures halts
// even if every device has reported.
func Evaluate(p Policy, stats StageStats, stage, numStages int) Decision {
	reported := stats.Succeeded + stats.Failed
	minReports := min(p.MinReports, stats.Cohort)
	if reported > 0 && reported >= minReports {
		if float64(stats.Failed)/float64(reported) > p.FailureThreshold {
			return Halt
		}
	}
	if reported < stats.Cohort {
		return Wait
	}
	if stage >= numStages-1 {
		return Complete
	}
	return Advance
}
