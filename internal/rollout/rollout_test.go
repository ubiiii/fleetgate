package rollout

import (
	"fmt"
	"math"
	"testing"
)

func TestBucketDeterministicAndInRange(t *testing.T) {
	for i := range 1000 {
		dev := fmt.Sprintf("dev-%d", i)
		b := Bucket("ro-1", dev)
		if b < 0 || b >= Buckets {
			t.Fatalf("bucket %d out of range", b)
		}
		if b != Bucket("ro-1", dev) {
			t.Fatal("bucket not deterministic")
		}
	}
}

func TestBucketDistribution(t *testing.T) {
	// With 20k devices, a 10% stage should hold ~10% of them.
	const n = 20000
	in := 0
	for i := range n {
		if InCohort(Bucket("ro-dist", fmt.Sprintf("dev-%d", i)), 10) {
			in++
		}
	}
	frac := float64(in) / n
	if math.Abs(frac-0.10) > 0.01 {
		t.Fatalf("10%% stage holds %.3f of devices", frac)
	}
}

func TestCohortMonotonicAcrossStages(t *testing.T) {
	// A device included at a lower percentage stays included at every
	// higher percentage.
	stages := []int{1, 5, 25, 50, 100}
	for i := range 2000 {
		b := Bucket("ro-mono", fmt.Sprintf("dev-%d", i))
		seen := false
		for _, p := range stages {
			in := InCohort(b, p)
			if seen && !in {
				t.Fatalf("device %d dropped out at %d%%", i, p)
			}
			seen = seen || in
		}
		if !seen {
			t.Fatalf("device %d not included at 100%%", i)
		}
	}
}

func TestBucketDiffersAcrossRollouts(t *testing.T) {
	same := 0
	for i := range 1000 {
		d := fmt.Sprintf("dev-%d", i)
		if InCohort(Bucket("ro-a", d), 10) && InCohort(Bucket("ro-b", d), 10) {
			same++
		}
	}
	// Independent 10% samples overlap ~1% (10 devices), not 10%.
	if same > 40 {
		t.Fatalf("canary cohorts overlap too much across rollouts: %d", same)
	}
}

func TestValidateStages(t *testing.T) {
	tests := []struct {
		stages []int
		ok     bool
	}{
		{[]int{100}, true},
		{[]int{10, 50, 100}, true},
		{nil, false},
		{[]int{10, 50}, false},
		{[]int{50, 10, 100}, false},
		{[]int{10, 10, 100}, false},
		{[]int{0, 100}, false},
		{[]int{10, 150}, false},
	}
	for _, tc := range tests {
		if err := ValidateStages(tc.stages); (err == nil) != tc.ok {
			t.Errorf("ValidateStages(%v) err=%v, want ok=%v", tc.stages, err, tc.ok)
		}
	}
}

func TestEvaluate(t *testing.T) {
	p := Policy{FailureThreshold: 0.2, MinReports: 3}
	tests := []struct {
		name  string
		stats StageStats
		stage int
		want  Decision
	}{
		{"no reports yet", StageStats{Cohort: 10}, 0, Wait},
		{"one failure, under min reports", StageStats{Cohort: 10, Failed: 1}, 0, Wait},
		{"min reports reached, 1/3 failed", StageStats{Cohort: 10, Succeeded: 2, Failed: 1}, 0, Halt},
		{"failure rate at threshold is tolerated", StageStats{Cohort: 10, Succeeded: 8, Failed: 2}, 0, Advance},
		{"all succeeded mid stage", StageStats{Cohort: 10, Succeeded: 10}, 1, Advance},
		{"all succeeded final stage", StageStats{Cohort: 10, Succeeded: 10}, 2, Complete},
		{"small cohort: min reports capped at cohort", StageStats{Cohort: 2, Failed: 2}, 0, Halt},
		{"small cohort all good", StageStats{Cohort: 1, Succeeded: 1}, 0, Advance},
		{"empty cohort advances", StageStats{Cohort: 0}, 0, Advance},
		{"halt wins even when complete", StageStats{Cohort: 4, Succeeded: 2, Failed: 2}, 2, Halt},
		{"partially reported, healthy", StageStats{Cohort: 10, Succeeded: 5}, 0, Wait},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Evaluate(p, tc.stats, tc.stage, 3); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestPolicyValidate(t *testing.T) {
	for _, p := range []Policy{{FailureThreshold: -0.1, MinReports: 1}, {FailureThreshold: 1, MinReports: 1}, {FailureThreshold: 0.1, MinReports: 0}} {
		if p.Validate() == nil {
			t.Errorf("%+v accepted", p)
		}
	}
	if (Policy{FailureThreshold: 0, MinReports: 1}).Validate() != nil {
		t.Error("zero-tolerance policy rejected")
	}
}
