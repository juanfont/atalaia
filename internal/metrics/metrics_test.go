package metrics

import (
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestMetricsRegisteredAndLabeled(t *testing.T) {
	CheckRequestsTotal.WithLabelValues("200").Inc()
	if got := testutil.ToFloat64(CheckRequestsTotal.WithLabelValues("200")); got != 1 {
		t.Errorf("CheckRequestsTotal{status=200}=%v, want 1", got)
	}

	DetectorFindingsTotal.WithLabelValues("gitleaks").Add(3)
	if got := testutil.ToFloat64(DetectorFindingsTotal.WithLabelValues("gitleaks")); got != 3 {
		t.Errorf("DetectorFindingsTotal{detector=gitleaks}=%v, want 3", got)
	}

	VerdictsTotal.WithLabelValues("confirmed").Inc()
	VerdictsTotal.WithLabelValues("dismissed").Add(2)
	if got := testutil.ToFloat64(VerdictsTotal.WithLabelValues("confirmed")); got != 1 {
		t.Errorf("VerdictsTotal{confirmed}=%v, want 1", got)
	}
	if got := testutil.ToFloat64(VerdictsTotal.WithLabelValues("dismissed")); got != 2 {
		t.Errorf("VerdictsTotal{dismissed}=%v, want 2", got)
	}

	LLMInflight.Inc()
	if got := testutil.ToFloat64(LLMInflight); got != 1 {
		t.Errorf("LLMInflight=%v, want 1", got)
	}
	LLMInflight.Dec()

	LLMMissingVerdictTotal.Inc()
	if got := testutil.ToFloat64(LLMMissingVerdictTotal); got != 1 {
		t.Errorf("LLMMissingVerdictTotal=%v, want 1", got)
	}
}

func TestCheckDurationHistogramAccepts(t *testing.T) {
	CheckDurationSeconds.WithLabelValues("detect").Observe(0.012)
	CheckDurationSeconds.WithLabelValues("llm").Observe(1.234)
	CheckDurationSeconds.WithLabelValues("total").Observe(1.250)
	// Smoke only — histograms aren't trivially inspectable without a registry,
	// the goal is to confirm no panic on the documented stage labels.
}

func TestObserveSweep(t *testing.T) {
	before := testutil.ToFloat64(SweepsTotal.WithLabelValues("done"))
	commits := testutil.ToFloat64(SweepCommitsTotal)
	ObserveSweep("done", 12, 3*time.Second)
	if got := testutil.ToFloat64(SweepsTotal.WithLabelValues("done")) - before; got != 1 {
		t.Fatalf("sweeps done += %v, want 1", got)
	}
	if got := testutil.ToFloat64(SweepCommitsTotal) - commits; got != 12 {
		t.Fatalf("commits += %v, want 12", got)
	}
	RegisterSweepGauges(func() (int, int) { return 2, 1 })
	if testutil.ToFloat64(sweepsQueued) != 2 || testutil.ToFloat64(sweepsRunning) != 1 {
		t.Fatal("gauges do not read the manager")
	}
}
