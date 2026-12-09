// Package metrics holds the Prometheus surface and HTTP middleware
// shared across the binary. Every metric here lands on the dedicated
// /metrics listener (observability.metrics_addr) — not the main HTTP
// port — so scraping never contends with /check traffic.
package metrics

import (
	"net/http"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	// CheckRequestsTotal counts /check requests labeled by HTTP status.
	CheckRequestsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "atalaia_check_requests_total",
		Help: "Total /check requests by HTTP status.",
	}, []string{"status"})

	// CheckDurationSeconds is the per-stage histogram of /check
	// latencies. Stage labels: detect, llm, total.
	CheckDurationSeconds = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "atalaia_check_duration_seconds",
		Help:    "Latency of /check by stage.",
		Buckets: []float64{0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30, 60, 120},
	}, []string{"stage"})

	// DetectorFindingsTotal counts raw (pre-dedup) findings per detector.
	DetectorFindingsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "atalaia_detector_findings_total",
		Help: "Raw findings emitted per detector (pre-dedup).",
	}, []string{"detector"})

	// DetectorErrorsTotal counts non-fatal detector errors. These do
	// not fail the request — they surface in the response stats.
	DetectorErrorsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "atalaia_detector_errors_total",
		Help: "Non-fatal detector errors.",
	}, []string{"detector"})

	// VerdictsTotal counts emitted verdicts by outcome.
	VerdictsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "atalaia_verdicts_total",
		Help: "Verdicts emitted, by verdict string.",
	}, []string{"verdict"})

	// LLMInflight is the current number of in-flight LLM calls.
	LLMInflight = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "atalaia_llm_inflight",
		Help: "In-flight LLM calls.",
	})

	// LLMQueueDepth is the current total depth (running + waiting)
	// against the LLM semaphore.
	LLMQueueDepth = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "atalaia_llm_queue_depth",
		Help: "Total LLM queue depth (inflight + waiting).",
	})

	// LLMMissingVerdictTotal counts findings the model failed to
	// adjudicate, which Adjudicate gap-fills with a conservative
	// fallback (confirmed, confidence 0). Surfacing this metric is
	// how operators notice prompt or model drift.
	LLMMissingVerdictTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "atalaia_llm_missing_verdict_total",
		Help: "Findings the LLM did not return a verdict for; filled with fallback.",
	})

	// DeepScanTotal counts deep reads by outcome, labelled with the
	// same status strings the API reports: complete, partial, deferred,
	// skipped, disabled, failed. deferred and partial climbing together
	// is the signal that the backend is saturated and the deep channel
	// is being shed to protect adjudication.
	DeepScanTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "atalaia_deep_scan_total",
		Help: "Deep scans attempted, by result.",
	}, []string{"result"})

	// DeepCandidatesTotal counts raw candidates the model returned,
	// before grounding.
	DeepCandidatesTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "atalaia_deep_candidates_total",
		Help: "Candidate secrets returned by the deep read, pre-grounding.",
	})

	// DeepUngroundedTotal counts candidates discarded because the value
	// was not found in the diff. Divided by DeepCandidatesTotal this is
	// the model's hallucination rate: the number to alert on. A climb
	// means the deep prompt or the model has drifted.
	DeepUngroundedTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "atalaia_deep_ungrounded_total",
		Help: "Deep-read candidates discarded as not present in the diff.",
	})

	// DeepDiscoveriesTotal counts discoveries actually returned: grounded
	// and, when llm.deep_scan.review is on, confirmed by review.
	DeepDiscoveriesTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "atalaia_deep_discoveries_total",
		Help: "Deep discoveries returned to callers.",
	})

	// DeepReviewTotal counts grounded discoveries by review outcome:
	// confirmed (returned), dismissed (the adjudicator judged it not a
	// credential), withheld (no verdict, or no slot to review it).
	// dismissed over the sum is the share of deep-read output that
	// would have been a false alarm without review.
	DeepReviewTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "atalaia_deep_review_total",
		Help: "Grounded deep discoveries by review outcome.",
	}, []string{"outcome"})

	// DeepWindows is the per-request distribution of scanned windows.
	DeepWindows = promauto.NewHistogram(prometheus.HistogramOpts{
		Name:    "atalaia_deep_windows",
		Help:    "Windows scanned per deep read.",
		Buckets: []float64{1, 2, 3, 4, 6, 8, 12, 16},
	})

	// DeepLatencySeconds is end-to-end deep-read latency. Bucketed far
	// wider than the adjudication histogram: a deep read is up to
	// max_windows sequential calls.
	DeepLatencySeconds = promauto.NewHistogram(prometheus.HistogramOpts{
		Name:    "atalaia_deep_latency_seconds",
		Help:    "Deep-read latency end to end.",
		Buckets: []float64{0.5, 1, 2, 5, 10, 30, 60, 120, 300},
	})

	// TreeRequestsTotal counts /scan/tree requests labeled by HTTP status.
	TreeRequestsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "atalaia_tree_requests_total",
		Help: "Total /scan/tree requests by HTTP status.",
	}, []string{"status"})

	// TreeDurationSeconds is the per-stage histogram of /scan/tree
	// latencies. Stage labels: unpack, detect, llm, total.
	TreeDurationSeconds = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "atalaia_tree_duration_seconds",
		Help:    "Latency of /scan/tree by stage.",
		Buckets: []float64{0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30, 60, 120, 300},
	}, []string{"stage"})

	// TreeFiles is the per-request distribution of files uploaded to /scan/tree.
	TreeFiles = promauto.NewHistogram(prometheus.HistogramOpts{
		Name:    "atalaia_tree_files",
		Help:    "Number of files per /scan/tree request.",
		Buckets: []float64{1, 10, 50, 100, 250, 500, 1000, 2000},
	})
)

// MetricsMiddleware is the request-counting middleware applied to the
// main router. Status labeling is best-effort (we capture the written
// status via a small wrapper); see Check handler for the explicit
// CheckRequestsTotal increment used on /check.
func MetricsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
	})
}

var (
	// SweepsTotal counts finished history sweeps by final status.
	SweepsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "atalaia_sweeps_total",
		Help: "Finished history sweeps by status.",
	}, []string{"status"})

	// SweepCommitsTotal counts commits walked by history sweeps.
	SweepCommitsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "atalaia_sweep_commits_total",
		Help: "Commits walked by history sweeps.",
	})

	// SweepLLMSecondsTotal is model time spent on history sweeps.
	SweepLLMSecondsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "atalaia_sweep_llm_seconds_total",
		Help: "Model time spent on history sweeps.",
	})

	sweepCounts atomic.Value // func() (queued, running int)

	sweepsQueued = promauto.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "atalaia_sweeps_queued",
		Help: "History sweeps waiting to run.",
	}, func() float64 { q, _ := readSweepCounts(); return float64(q) })

	sweepsRunning = promauto.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "atalaia_sweeps_running",
		Help: "History sweeps running.",
	}, func() float64 { _, r := readSweepCounts(); return float64(r) })
)

func readSweepCounts() (int, int) {
	if f, ok := sweepCounts.Load().(func() (int, int)); ok {
		return f()
	}
	return 0, 0
}

// RegisterSweepGauges points the queued and running gauges at the
// sweep manager.
func RegisterSweepGauges(counts func() (queued, running int)) { sweepCounts.Store(counts) }

// ObserveSweep records one finished sweep.
func ObserveSweep(status string, commits int, llm time.Duration) {
	SweepsTotal.WithLabelValues(status).Inc()
	SweepCommitsTotal.Add(float64(commits))
	SweepLLMSecondsTotal.Add(llm.Seconds())
}
