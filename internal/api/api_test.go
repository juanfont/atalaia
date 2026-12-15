package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/juanfont/atalaia/apitypes"
	"github.com/juanfont/atalaia/internal/audit"
	"github.com/juanfont/atalaia/internal/detector"
	"github.com/juanfont/atalaia/internal/llm"
	"github.com/juanfont/atalaia/internal/types"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// fakeAdjudicator is a deterministic stand-in for the API tests. It
// returns one "confirmed" verdict per finding by default and lets the
// test override Adjudicate behavior. Probe is unused by /readyz now
// (the Reachability watcher owns reachability) but stays on the
// interface to satisfy *llm.Adjudicator.
type fakeAdjudicator struct {
	probeErr     error
	adjudicate   func(deduped []detector.DedupedFinding) (llm.AdjudicateResult, error)
	captureFinds *[]detector.DedupedFinding
	review       func(ds []llm.Discovery) (llm.ReviewResult, error)
	reviewed     []llm.Discovery
}

// Review confirms every discovery unless a test supplies review.
func (f *fakeAdjudicator) Review(_ context.Context, _ []byte, ds []llm.Discovery, _ time.Duration) (llm.ReviewResult, error) {
	f.reviewed = append(f.reviewed, ds...)
	if f.review != nil {
		return f.review(ds)
	}
	return llm.ReviewResult{Admitted: true, Kept: ds}, nil
}

func (f *fakeAdjudicator) Probe(_ context.Context) error { return f.probeErr }

func (f *fakeAdjudicator) PromptFingerprint() string { return "test:000000000000" }

// fakeReachability lets a test pin the cached readiness state.
type fakeReachability struct{ ready bool }

func (f fakeReachability) Ready() bool { return f.ready }

func (f *fakeAdjudicator) Adjudicate(_ context.Context, _ []byte, deduped []detector.DedupedFinding) (llm.AdjudicateResult, error) {
	if f.captureFinds != nil {
		*f.captureFinds = append(*f.captureFinds, deduped...)
	}
	if f.adjudicate != nil {
		return f.adjudicate(deduped)
	}
	verdicts := make([]llm.Verdict, len(deduped))
	for i, d := range deduped {
		verdicts[i] = llm.Verdict{
			FindingID:  d.ID,
			Verdict:    llm.VerdictConfirmed,
			Confidence: 0.5,
			Reason:     "fake",
		}
	}
	return llm.AdjudicateResult{
		Result: llm.Result{
			Verdicts:   verdicts,
			LLMInvoked: len(verdicts) > 0,
			LLMCalls:   1,
			LLMLatency: 7 * time.Millisecond,
		},
	}, nil
}

func (f *fakeAdjudicator) AdjudicateTree(ctx context.Context, _ []detector.TreeFile, deduped []detector.DedupedFinding) (llm.AdjudicateResult, error) {
	return f.Adjudicate(ctx, nil, deduped)
}

func newTestServer(t *testing.T, adj Adjudicator) *httptest.Server {
	// Default reachability matches the previous /readyz behavior:
	// "ready" unless the test explicitly says otherwise. Use
	// newTestServerWithReachability for the not-ready case.
	return newTestServerWithReachability(t, adj, fakeReachability{ready: true})
}

func newTestServerWithReachability(t *testing.T, adj Adjudicator, r Reachability) *httptest.Server {
	t.Helper()
	return newTestServerWith(t, adj, r, nil, nil)
}

// newTestServerWith lets a test adjust the config and supply an audit
// writer before the app is built.
func newTestServerWith(t *testing.T, adj Adjudicator, r Reachability, tweak func(*types.Config), aw audit.Writer) *httptest.Server {
	t.Helper()
	cfg := &types.Config{
		Server:    types.ServerConfig{MaxBodyBytes: 1 << 20},
		Detectors: types.DetectorsConfig{Enabled: []string{"gitleaks"}},
		LLM:       types.LLMConfig{Model: "test-model"},
	}
	if tweak != nil {
		tweak(cfg)
	}
	g, err := detector.NewGitleaks(cfg.Detectors.Gitleaks)
	if err != nil {
		t.Fatalf("gitleaks: %v", err)
	}

	router := mux.NewRouter()
	if _, err := NewApp(context.Background(), Deps{
		Config:       cfg,
		Detectors:    []detector.Detector{g},
		Adjudicator:  adj,
		Reachability: r,
		Audit:        aw,
		Version:      "test",
		Router:       router,
	}); err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	return httptest.NewServer(router)
}

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return b
}

func TestCheck_RawDiff(t *testing.T) {
	srv := newTestServer(t, &fakeAdjudicator{})
	defer srv.Close()

	body := loadFixture(t, "sample.diff")
	resp, err := http.Post(srv.URL+"/check", "text/x-diff", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST /check: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d body=%s", resp.StatusCode, raw)
	}

	var out apitypes.CheckResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.RequestID == "" {
		t.Errorf("missing request_id")
	}
	if len(out.Verdicts) == 0 {
		t.Fatalf("expected at least one verdict, got 0")
	}
	for _, v := range out.Verdicts {
		if v.Verdict != apitypes.VerdictConfirmed {
			t.Errorf("verdict=%q, want confirmed (fake adjudicator)", v.Verdict)
		}
		if v.MatchPreview == "AKIA1234ABCDEFGHIJKL" {
			t.Errorf("match_preview leaked raw match: %q", v.MatchPreview)
		}
		if !strings.Contains(v.MatchPreview, "****") {
			t.Errorf("match_preview missing mask: %q", v.MatchPreview)
		}
		if len(v.Detections) == 0 {
			t.Errorf("verdict missing detections trail: %+v", v)
		}
	}
	if !out.Stats.LLMInvoked {
		t.Errorf("Stats.LLMInvoked=false, want true")
	}
	if out.Stats.LLMCalls != 1 {
		t.Errorf("Stats.LLMCalls=%d, want 1", out.Stats.LLMCalls)
	}
	if out.Stats.Confirmed != len(out.Verdicts) {
		t.Errorf("Stats.Confirmed=%d, want %d", out.Stats.Confirmed, len(out.Verdicts))
	}
}

func TestCheck_JSONBody(t *testing.T) {
	srv := newTestServer(t, &fakeAdjudicator{})
	defer srv.Close()

	diff := string(loadFixture(t, "sample.diff"))
	reqBody, _ := json.Marshal(apitypes.CheckRequest{Diff: diff})
	resp, err := http.Post(srv.URL+"/check", "application/json", bytes.NewReader(reqBody))
	if err != nil {
		t.Fatalf("POST /check: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d body=%s", resp.StatusCode, raw)
	}
}

func TestCheck_IDStableAcrossRequests(t *testing.T) {
	srv := newTestServer(t, &fakeAdjudicator{})
	defer srv.Close()
	body := loadFixture(t, "sample.diff")

	post := func() apitypes.CheckResponse {
		resp, err := http.Post(srv.URL+"/check", "text/x-diff", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("POST: %v", err)
		}
		defer resp.Body.Close()
		var out apitypes.CheckResponse
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return out
	}

	a, b := post(), post()
	if a.RequestID == b.RequestID {
		t.Errorf("request_id should differ across requests, got %q twice", a.RequestID)
	}
	if len(a.Verdicts) != len(b.Verdicts) {
		t.Fatalf("verdict count differs: %d vs %d", len(a.Verdicts), len(b.Verdicts))
	}
	for i := range a.Verdicts {
		if a.Verdicts[i].ID != b.Verdicts[i].ID {
			t.Errorf("verdict[%d].id not stable: %q vs %q", i, a.Verdicts[i].ID, b.Verdicts[i].ID)
		}
	}
}

func TestCheck_AcceptsXRequestIDHeader(t *testing.T) {
	srv := newTestServer(t, &fakeAdjudicator{})
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/check", bytes.NewReader(loadFixture(t, "sample.diff")))
	req.Header.Set("Content-Type", "text/x-diff")
	req.Header.Set("X-Request-ID", "trace-abc.123:99")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if got := resp.Header.Get("X-Request-ID"); got != "trace-abc.123:99" {
		t.Errorf("response X-Request-ID=%q, want caller-supplied", got)
	}
	var out apitypes.CheckResponse
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if out.RequestID != "trace-abc.123:99" {
		t.Errorf("body request_id=%q, want caller-supplied", out.RequestID)
	}
}

func TestCheck_RejectsMalformedXRequestID(t *testing.T) {
	srv := newTestServer(t, &fakeAdjudicator{})
	defer srv.Close()
	// net/http refuses to put control chars or newlines on the wire,
	// so these cases all exercise the server-side validator on inputs
	// the client will actually send.
	cases := []string{
		"has spaces inside",
		"has/slash",
		"has=equals",
		"has(parens)",
		strings.Repeat("a", 200),
	}
	for _, raw := range cases {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/check", bytes.NewReader(loadFixture(t, "sample.diff")))
		req.Header.Set("Content-Type", "text/x-diff")
		req.Header.Set("X-Request-ID", raw)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST: %v", err)
		}
		got := resp.Header.Get("X-Request-ID")
		resp.Body.Close()
		if got == raw {
			t.Errorf("malformed X-Request-ID %q echoed back; should have been replaced with ULID", raw)
		}
		if got == "" {
			t.Errorf("response missing X-Request-ID for malformed input %q", raw)
		}
	}
}

func TestCheck_EmptyBody(t *testing.T) {
	srv := newTestServer(t, &fakeAdjudicator{})
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/check", "text/x-diff", bytes.NewReader(nil))
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("empty body status=%d, want 400", resp.StatusCode)
	}
}

func TestCheck_QueueFullReturns503(t *testing.T) {
	adj := &fakeAdjudicator{
		adjudicate: func([]detector.DedupedFinding) (llm.AdjudicateResult, error) {
			return llm.AdjudicateResult{}, llm.ErrQueueFull
		},
	}
	srv := newTestServer(t, adj)
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/check", "text/x-diff", bytes.NewReader(loadFixture(t, "sample.diff")))
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("status=%d, want 503", resp.StatusCode)
	}
}

func TestCheck_LLMErrorReturns502(t *testing.T) {
	adj := &fakeAdjudicator{
		adjudicate: func([]detector.DedupedFinding) (llm.AdjudicateResult, error) {
			return llm.AdjudicateResult{}, errors.New("upstream boom")
		},
	}
	srv := newTestServer(t, adj)
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/check", "text/x-diff", bytes.NewReader(loadFixture(t, "sample.diff")))
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status=%d, want 502", resp.StatusCode)
	}
}

func TestHealthz_AlwaysOK(t *testing.T) {
	// /healthz is the liveness probe — it should stay 200 even when
	// the LLM is unreachable so orchestrators don't restart the pod
	// over an upstream blip.
	srv := newTestServerWithReachability(t, &fakeAdjudicator{}, fakeReachability{ready: false})
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200 (liveness independent of LLM)", resp.StatusCode)
	}
}

func TestReadyz_OK(t *testing.T) {
	srv := newTestServer(t, &fakeAdjudicator{})
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200", resp.StatusCode)
	}
	var h apitypes.HealthzResponse
	if err := json.NewDecoder(resp.Body).Decode(&h); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !h.LLMReachable {
		t.Errorf("LLMReachable=false, want true")
	}
}

func TestReadyz_LLMUnreachable(t *testing.T) {
	srv := newTestServerWithReachability(t, &fakeAdjudicator{}, fakeReachability{ready: false})
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("status=%d, want 503", resp.StatusCode)
	}
}

func newAuthedServer(t *testing.T, token string) *httptest.Server {
	t.Helper()
	cfg := &types.Config{
		Server:    types.ServerConfig{MaxBodyBytes: 1 << 20, AuthToken: token},
		Detectors: types.DetectorsConfig{Enabled: []string{"gitleaks"}},
		LLM:       types.LLMConfig{Model: "test-model"},
	}
	g, err := detector.NewGitleaks(cfg.Detectors.Gitleaks)
	if err != nil {
		t.Fatalf("gitleaks: %v", err)
	}
	router := mux.NewRouter()
	if _, err := NewApp(context.Background(), Deps{
		Config:       cfg,
		Detectors:    []detector.Detector{g},
		Adjudicator:  &fakeAdjudicator{},
		Reachability: fakeReachability{ready: true},
		Version:      "test",
		Router:       router,
	}); err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	return httptest.NewServer(router)
}

func TestAuth_NoTokenConfigured_StaysOpen(t *testing.T) {
	srv := newTestServer(t, &fakeAdjudicator{})
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/check", "text/x-diff", bytes.NewReader(loadFixture(t, "sample.diff")))
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status=%d, want 200 (no token configured -> open)", resp.StatusCode)
	}
}

func TestAuth_MissingHeader_Returns401(t *testing.T) {
	srv := newAuthedServer(t, "s3cret-token")
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/check", "text/x-diff", bytes.NewReader(loadFixture(t, "sample.diff")))
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status=%d, want 401", resp.StatusCode)
	}
	if got := resp.Header.Get("WWW-Authenticate"); got == "" {
		t.Errorf("missing WWW-Authenticate header on 401")
	}
}

func TestAuth_WrongToken_Returns401(t *testing.T) {
	srv := newAuthedServer(t, "s3cret-token")
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/check", bytes.NewReader(loadFixture(t, "sample.diff")))
	req.Header.Set("Content-Type", "text/x-diff")
	req.Header.Set("Authorization", "Bearer wrong-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status=%d, want 401", resp.StatusCode)
	}
}

func TestAuth_CorrectToken_PassesThrough(t *testing.T) {
	srv := newAuthedServer(t, "s3cret-token")
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/check", bytes.NewReader(loadFixture(t, "sample.diff")))
	req.Header.Set("Content-Type", "text/x-diff")
	req.Header.Set("Authorization", "Bearer s3cret-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status=%d, want 200", resp.StatusCode)
	}
}

func TestAuth_HealthzAndReadyzStayOpen(t *testing.T) {
	srv := newAuthedServer(t, "s3cret-token")
	defer srv.Close()
	for _, path := range []string{"/healthz", "/readyz", "/version"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusUnauthorized {
			t.Errorf("%s returned 401; orchestrator probes must stay open", path)
		}
	}
}

func TestVersion(t *testing.T) {
	srv := newTestServer(t, &fakeAdjudicator{})
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/version")
	if err != nil {
		t.Fatalf("GET /version: %v", err)
	}
	defer resp.Body.Close()
	var v apitypes.VersionResponse
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if v.Atalaia != "test" {
		t.Errorf("Atalaia=%q, want test", v.Atalaia)
	}
	if v.LLMModel != "test-model" {
		t.Errorf("LLMModel=%q, want test-model", v.LLMModel)
	}
}

// stubDetector is a test detector with controllable output. It spawns
// nothing; it just returns whatever the test wires up.
type stubDetector struct {
	name string
	find []detector.Finding
	err  error
}

func (s stubDetector) Name() string { return s.name }
func (s stubDetector) Scan(context.Context, []byte) ([]detector.Finding, error) {
	return s.find, s.err
}

func newTestServerWithDetectors(t *testing.T, adj Adjudicator, dets ...detector.Detector) *httptest.Server {
	t.Helper()
	cfg := &types.Config{
		Server:    types.ServerConfig{MaxBodyBytes: 1 << 20},
		Detectors: types.DetectorsConfig{Enabled: []string{"stub"}},
		LLM:       types.LLMConfig{Model: "test-model"},
	}
	router := mux.NewRouter()
	if _, err := NewApp(context.Background(), Deps{
		Config:       cfg,
		Detectors:    dets,
		Adjudicator:  adj,
		Reachability: fakeReachability{ready: true},
		Version:      "test",
		Router:       router,
	}); err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	return httptest.NewServer(router)
}

// A scan where every detector failed and nothing was found must not
// report a false "clean": it returns a retryable 503, not 200.
func TestCheck_InconclusiveScanReturns503(t *testing.T) {
	srv := newTestServerWithDetectors(t, &fakeAdjudicator{},
		stubDetector{name: "trufflehog", err: errors.New("signal: killed")})
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/check", "text/x-diff", strings.NewReader("diff --git a/x b/x\n+secret\n"))
	if err != nil {
		t.Fatalf("POST /check: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d, want 503; body=%s", resp.StatusCode, raw)
	}
	raw, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(raw), "trufflehog") {
		t.Errorf("503 body should name the failed detector; got %s", raw)
	}
}

// A partial failure (one detector errors, another finds something)
// must still return 200 with verdicts, and surface the failure in
// stats.detector_errors so the caller knows the scan was incomplete.
func TestCheck_PartialFailureSurfacesInStats(t *testing.T) {
	found := []detector.Finding{{
		DetectorType: "gitleaks", DetectorName: "generic", File: "x", Line: 1, Match: "AKIA1234ABCDEFGHIJKL",
	}}
	srv := newTestServerWithDetectors(t, &fakeAdjudicator{},
		stubDetector{name: "gitleaks", find: found},
		stubDetector{name: "trufflehog", err: errors.New("signal: killed")})
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/check", "text/x-diff", strings.NewReader("diff --git a/x b/x\n+AKIA1234ABCDEFGHIJKL\n"))
	if err != nil {
		t.Fatalf("POST /check: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d, want 200; body=%s", resp.StatusCode, raw)
	}
	var out apitypes.CheckResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(out.Stats.DetectorErrors) != 1 || out.Stats.DetectorErrors[0].Detector != "trufflehog" {
		t.Fatalf("want one detector_errors entry for trufflehog, got %+v", out.Stats.DetectorErrors)
	}
	if len(out.Verdicts) == 0 {
		t.Errorf("partial failure should still report the finding gitleaks produced")
	}
}

// trufflehog and kingfisher read the whole diff: a value on a removed
// line, or an unchanged one shown around an edit, comes back with no
// file. Seen there, it isn't something the diff adds: it never reaches
// the model or the verdicts, and stats.unlocated counts it. A value
// found nowhere still goes out with no file, and so does one verified
// live: dropping either could hide a new secret.
func TestCheck_OnlyAddedLinesCount(t *testing.T) {
	diff := "diff --git a/demo/old.env b/demo/old.env\ndeleted file mode 100644\n--- a/demo/old.env\n+++ /dev/null\n@@ -1,2 +0,0 @@\n" +
		"-# old\n-KEY=demo-removed-Rt4Vb8\n" +
		"diff --git a/demo/app.env b/demo/app.env\n--- a/demo/app.env\n+++ b/demo/app.env\n@@ -1,2 +1,4 @@\n" +
		" OLD=demo-unchanged-Kp3Hs6\n+NEW=demo-added-Zq7Lw2Xn\n+DB=postgresql://demo:Live-Pw-91@db.demo.internal\n # end\n"
	ghost := func(match string, verified bool) detector.Finding {
		return detector.Finding{DetectorType: "trufflehog", DetectorName: "Demo", Match: match, Verified: verified}
	}
	var seen []detector.DedupedFinding
	srv := newTestServerWithDetectors(t, &fakeAdjudicator{captureFinds: &seen},
		stubDetector{name: "trufflehog", find: []detector.Finding{
			{DetectorType: "trufflehog", DetectorName: "Demo", File: "demo/app.env", Line: 2, Match: "demo-added-Zq7Lw2Xn"},
			ghost("demo-removed-Rt4Vb8", false),
			ghost("demo-unchanged-Kp3Hs6", false),
			ghost("demo-nowhere-Hq2Ws5", false),
			ghost("demo-removed-Rt4Vb8-but-verified", true),
		}},
		stubDetector{name: "other", find: []detector.Finding{{DetectorType: "other", DetectorName: "Demo", Match: "demo-removed-Rt4Vb8"}}})
	defer srv.Close()
	// The verified one is a different value, as trufflehog would see it; make the diff hold it too.
	diff = strings.Replace(diff, "-# old\n", "-# old\n-ALSO=demo-removed-Rt4Vb8-but-verified\n", 1)
	resp, err := http.Post(srv.URL+"/check", "text/x-diff", strings.NewReader(diff))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out apitypes.CheckResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, d := range seen {
		got = append(got, d.Match)
	}
	slices.Sort(got)
	// Only trufflehog and kingfisher read lines a diff doesn't add: another
	// detector's unplaced finding goes on.
	want := []string{"demo-added-Zq7Lw2Xn", "demo-nowhere-Hq2Ws5", "demo-removed-Rt4Vb8", "demo-removed-Rt4Vb8-but-verified"}
	if resp.StatusCode != http.StatusOK || !slices.Equal(got, want) || len(out.Verdicts) != 4 {
		t.Fatalf("status %d, the model saw %v, %d verdicts", resp.StatusCode, got, len(out.Verdicts))
	}
	if out.Stats.Unlocated != 2 || out.Stats.RawFindings != 6 {
		t.Errorf("stats %+v", out.Stats)
	}
}

// When a detector failed and all the others found is on lines the diff
// doesn't add, the scan is as inconclusive as one that found nothing.
func TestCheck_InconclusiveWhenOnlyUnaddedLinesRemain(t *testing.T) {
	diff := "diff --git a/demo/a.env b/demo/a.env\n--- a/demo/a.env\n+++ b/demo/a.env\n@@ -1 +1,2 @@\n KEY=demo-unchanged-Kp3Hs6\n+# note\n"
	srv := newTestServerWithDetectors(t, &fakeAdjudicator{},
		stubDetector{name: "trufflehog", find: []detector.Finding{{DetectorType: "trufflehog", DetectorName: "Demo", Match: "demo-unchanged-Kp3Hs6"}}},
		stubDetector{name: "kingfisher", err: errors.New("signal: killed")})
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/check", "text/x-diff", strings.NewReader(diff))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", resp.StatusCode)
	}
}

func TestCountVerdicts_CountsUnreviewedSeparately(t *testing.T) {
	vs := []apitypes.Verdict{
		{Verdict: apitypes.VerdictConfirmed},
		{Verdict: apitypes.VerdictDismissed},
		{Verdict: apitypes.VerdictDismissed},
		{Verdict: apitypes.VerdictUnreviewed},
		{Verdict: apitypes.VerdictUnreviewed},
	}
	c, d, u := countVerdicts(vs)
	if c != 1 || d != 2 || u != 2 {
		t.Errorf("countVerdicts = (%d,%d,%d), want (1,2,2)", c, d, u)
	}
	// An unreviewed gap-fill must NOT inflate the confirmed count — that
	// was the bug that turned model hiccups into 'confirmed credential'
	// alerts.
	if c != 1 {
		t.Errorf("unreviewed leaked into confirmed: confirmed=%d", c)
	}
}

// fakeDeepScanner stands in for *llm.DeepReader. It returns candidates
// verbatim; the handler is responsible for grounding them, which is
// what these tests exercise.
type fakeDeepScanner struct {
	result llm.DeepResult
	err    error
	calls  int
}

func (f *fakeDeepScanner) Scan(_ context.Context, _ []byte, _ int) (llm.DeepResult, error) {
	f.calls++
	return f.result, f.err
}

func (f *fakeDeepScanner) PromptFingerprint() string { return "gemma4_deep:abc123" }

// apiDeepDiff is the reported quirk in miniature, with both premises
// verified against gitleaks: DATABASE_PASSWORD fires generic-api-key,
// and the password inside the curl URL fires nothing at all. So the
// detector channel sees one finding and the real leak is invisible to
// it.
const apiDeepDiff = `diff --git a/config/settings.py b/config/settings.py
--- a/config/settings.py
+++ b/config/settings.py
@@ -10,1 +10,2 @@
 DEBUG = False
+DATABASE_PASSWORD = "Xk7pQm2vRt9wZs4yBn6hLd3fJc8gVa5e"
diff --git a/scripts/reindex.sh b/scripts/reindex.sh
--- a/scripts/reindex.sh
+++ b/scripts/reindex.sh
@@ -1,1 +1,2 @@
 #!/bin/sh
+RESULT=$(curl -sS https://svc:Tr0ubad0ur-Winter-2026@search.example.internal/_reindex)
`

// deepURLPassword is the credential in apiDeepDiff that no detector
// flags: the whole point of the deep channel.
const deepURLPassword = "Tr0ubad0ur-Winter-2026"

func newDeepTestServer(t *testing.T, deep DeepScanner) *httptest.Server {
	t.Helper()
	return newDeepReviewTestServer(t, deep, &fakeAdjudicator{}, false)
}

func newDeepReviewTestServer(t *testing.T, deep DeepScanner, adj *fakeAdjudicator, review bool) *httptest.Server {
	t.Helper()
	return newDeepFingerprintTestServer(t, deep, adj, review, types.FingerprintConfig{})
}

func newDeepFingerprintTestServer(t *testing.T, deep DeepScanner, adj *fakeAdjudicator, review bool, fp types.FingerprintConfig, clients ...types.ClientConfig) *httptest.Server {
	t.Helper()
	cfg := &types.Config{
		Fingerprint: fp,
		Server:      types.ServerConfig{MaxBodyBytes: 1 << 20, Clients: clients},
		Detectors:   types.DetectorsConfig{Enabled: []string{"gitleaks"}},
		LLM:         types.LLMConfig{Model: "test-model", DeepScan: types.DeepScanConfig{Review: review}},
	}
	g, err := detector.NewGitleaks(cfg.Detectors.Gitleaks)
	if err != nil {
		t.Fatalf("gitleaks: %v", err)
	}

	router := mux.NewRouter()
	if _, err := NewApp(context.Background(), Deps{
		Config:       cfg,
		Detectors:    []detector.Detector{g},
		Adjudicator:  adj,
		DeepScanner:  deep,
		Reachability: fakeReachability{ready: true},
		Version:      "test",
		Router:       router,
	}); err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	return httptest.NewServer(router)
}

func postDeepCheck(t *testing.T, srv *httptest.Server, diff string, deep bool) (*http.Response, apitypes.CheckResponse) {
	t.Helper()
	url := srv.URL + "/check"
	if deep {
		url += "?deep=1"
	}
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(diff))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "text/x-diff")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	var out apitypes.CheckResponse
	if res.StatusCode == http.StatusOK {
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatalf("decode: %v; body=%s", err, body)
		}
	}
	return res, out
}

func TestCheck_NoDeepFlagMakesNoDeepCall(t *testing.T) {
	deep := &fakeDeepScanner{}
	srv := newDeepTestServer(t, deep)
	defer srv.Close()

	res, resp := postDeepCheck(t, srv, apiDeepDiff, false)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	if deep.calls != 0 {
		t.Errorf("default path must not deep scan, made %d calls", deep.calls)
	}
	if resp.Discoveries != nil {
		t.Errorf("discoveries must be absent without deep: %+v", resp.Discoveries)
	}
	if resp.Stats.DeepScan != nil {
		t.Errorf("deep_scan stats must be absent without deep: %+v", resp.Stats.DeepScan)
	}
}

func TestCheck_DeepFlagReturnsDiscoveries(t *testing.T) {
	deep := &fakeDeepScanner{result: llm.DeepResult{
		Status: llm.DeepComplete,
		Candidates: []llm.DeepCandidate{{
			Value:      deepURLPassword,
			Kind:       "credential",
			Confidence: 0.9,
			Reason:     "basic-auth password embedded in a URL",
		}},
		Calls:   1,
		Windows: 1,
	}}
	srv := newDeepTestServer(t, deep)
	defer srv.Close()

	res, resp := postDeepCheck(t, srv, apiDeepDiff, true)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	if deep.calls != 1 {
		t.Fatalf("deep scan should have run once, ran %d", deep.calls)
	}
	if len(resp.Discoveries) != 1 {
		t.Fatalf("want 1 discovery, got %d (%+v)", len(resp.Discoveries), resp.Discoveries)
	}
	d := resp.Discoveries[0]
	if d.File != "scripts/reindex.sh" || d.Line != 2 {
		t.Errorf("discovery mislocated: %+v", d)
	}
	if strings.Contains(d.MatchPreview, deepURLPassword) {
		t.Errorf("raw value in response: %q", d.MatchPreview)
	}
	// The detector finding and the discovery are different secrets in
	// different files. Both must be reported, in their own channels.
	if len(resp.Verdicts) != 1 {
		t.Errorf("want the detector finding still in verdicts[], got %d", len(resp.Verdicts))
	}
	if resp.Stats.DeepScan == nil || !resp.Stats.DeepScan.Ran {
		t.Fatalf("deep_scan stats must report ran: %+v", resp.Stats.DeepScan)
	}
	if resp.Stats.DeepScan.Discovered != 1 {
		t.Errorf("Discovered = %d, want 1", resp.Stats.DeepScan.Discovered)
	}
}

// The anti-hallucination gate, end to end through the handler.
func TestCheck_DeepHallucinationIsDropped(t *testing.T) {
	deep := &fakeDeepScanner{result: llm.DeepResult{
		Status: llm.DeepComplete,
		Candidates: []llm.DeepCandidate{{
			Value:      "sk-live-THIS-IS-NOT-IN-THE-DIFF",
			Kind:       "credential",
			Confidence: 0.99,
			Reason:     "very confident and completely made up",
		}},
		Calls:   1,
		Windows: 1,
	}}
	srv := newDeepTestServer(t, deep)
	defer srv.Close()

	_, resp := postDeepCheck(t, srv, apiDeepDiff, true)
	if len(resp.Discoveries) != 0 {
		t.Errorf("invented value must not reach the caller: %+v", resp.Discoveries)
	}
	if resp.Stats.DeepScan.Ungrounded != 1 {
		t.Errorf("Ungrounded = %d, want 1", resp.Stats.DeepScan.Ungrounded)
	}
}

func TestCheck_DeepFailureDoesNotFailRequest(t *testing.T) {
	deep := &fakeDeepScanner{err: errors.New("backend exploded")}
	srv := newDeepTestServer(t, deep)
	defer srv.Close()

	res, resp := postDeepCheck(t, srv, apiDeepDiff, true)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("deep failure must not fail the request, got %d", res.StatusCode)
	}
	if len(resp.Verdicts) == 0 {
		t.Error("verdicts must survive a deep failure")
	}
	if resp.Stats.DeepScan == nil || resp.Stats.DeepScan.Error == "" {
		t.Error("deep failure must be reported in stats, never silently absent")
	}
	if resp.Stats.DeepScan.Ran {
		t.Error("a failed deep scan must not report ran")
	}
}

// Deep scan disabled by the operator: the request succeeds and says so,
// rather than answering as though the scan happened.
func TestCheck_DeepDisabledReportsNotRan(t *testing.T) {
	srv := newDeepTestServer(t, nil)
	defer srv.Close()

	res, resp := postDeepCheck(t, srv, apiDeepDiff, true)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	if resp.Stats.DeepScan == nil {
		t.Fatal("a deep request must always carry deep_scan stats")
	}
	if resp.Stats.DeepScan.Ran {
		t.Error("disabled deep scan must report ran: false")
	}
}

func TestCheck_DeepFlagViaJSONBody(t *testing.T) {
	deep := &fakeDeepScanner{}
	srv := newDeepTestServer(t, deep)
	defer srv.Close()

	body, err := json.Marshal(apitypes.CheckRequest{Diff: apiDeepDiff, Deep: true})
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.Post(srv.URL+"/check", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	if deep.calls != 1 {
		t.Errorf("deep flag in the JSON body must trigger the scan, calls=%d", deep.calls)
	}
}

func TestVersion_ReportsDeepPromptFingerprint(t *testing.T) {
	srv := newDeepTestServer(t, &fakeDeepScanner{})
	defer srv.Close()

	res, err := http.Get(srv.URL + "/version")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()

	var v apitypes.VersionResponse
	if err := json.NewDecoder(res.Body).Decode(&v); err != nil {
		t.Fatal(err)
	}
	if v.PromptDeep != "gemma4_deep:abc123" {
		t.Errorf("PromptDeep = %q, want the deep fingerprint", v.PromptDeep)
	}
}

func TestVersion_OmitsDeepFingerprintWhenDisabled(t *testing.T) {
	srv := newDeepTestServer(t, nil)
	defer srv.Close()

	res, err := http.Get(srv.URL + "/version")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()

	var v apitypes.VersionResponse
	if err := json.NewDecoder(res.Body).Decode(&v); err != nil {
		t.Fatal(err)
	}
	if v.PromptDeep != "" {
		t.Errorf("PromptDeep = %q, want empty when deep scan is off", v.PromptDeep)
	}
}

// ---- deep admission: the shallow result must never pay for the deep read ----

// orderedDeepScanner records when Scan runs relative to adjudication,
// via a shared sequence the fake adjudicator also appends to.
type orderedDeepScanner struct {
	seq    *[]string
	result llm.DeepResult
}

func (o *orderedDeepScanner) Scan(_ context.Context, _ []byte, _ int) (llm.DeepResult, error) {
	*o.seq = append(*o.seq, "deep")
	return o.result, nil
}
func (o *orderedDeepScanner) PromptFingerprint() string { return "gemma4_deep:abc123" }

func newDeepTestServerWith(t *testing.T, adj Adjudicator, deep DeepScanner) *httptest.Server {
	t.Helper()
	cfg := &types.Config{
		Server:    types.ServerConfig{MaxBodyBytes: 1 << 20},
		Detectors: types.DetectorsConfig{Enabled: []string{"gitleaks"}},
		LLM:       types.LLMConfig{Model: "test-model"},
	}
	g, err := detector.NewGitleaks(cfg.Detectors.Gitleaks)
	if err != nil {
		t.Fatalf("gitleaks: %v", err)
	}
	router := mux.NewRouter()
	if _, err := NewApp(context.Background(), Deps{
		Config: cfg, Detectors: []detector.Detector{g}, Adjudicator: adj,
		DeepScanner: deep, Reachability: fakeReachability{ready: true},
		Version: "test", Router: router,
	}); err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	return httptest.NewServer(router)
}

// The deep read runs after adjudication, not alongside it. Concurrent
// admission let the deep read take the one LLM slot first, turning its
// own request's adjudication into a queued waiter it then yielded to:
// every deep request deferred itself. Sequencing removes the
// self-contention; at max_inflight 1 the overlap bought nothing anyway.
func TestCheck_DeepRunsAfterAdjudication(t *testing.T) {
	var seq []string
	adj := &fakeAdjudicator{adjudicate: func(deduped []detector.DedupedFinding) (llm.AdjudicateResult, error) {
		seq = append(seq, "adjudicate")
		verdicts := make([]llm.Verdict, len(deduped))
		for i, d := range deduped {
			verdicts[i] = llm.Verdict{FindingID: d.ID, Verdict: llm.VerdictDismissed, Confidence: 0.9, Reason: "fake"}
		}
		return llm.AdjudicateResult{Result: llm.Result{Verdicts: verdicts, LLMInvoked: true, LLMCalls: 1}}, nil
	}}
	deep := &orderedDeepScanner{seq: &seq, result: llm.DeepResult{Status: llm.DeepComplete}}
	srv := newDeepTestServerWith(t, adj, deep)
	defer srv.Close()

	res, _ := postDeepCheck(t, srv, apiDeepDiff, true)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	if len(seq) != 2 || seq[0] != "adjudicate" || seq[1] != "deep" {
		t.Errorf("order = %v, want [adjudicate deep]", seq)
	}
}

func TestCheck_DeepDeferredIsA200WithShallowResult(t *testing.T) {
	deep := &fakeDeepScanner{result: llm.DeepResult{Status: llm.DeepDeferred, Reason: "backend busy", Windows: 2}}
	srv := newDeepTestServer(t, deep)
	defer srv.Close()

	res, resp := postDeepCheck(t, srv, apiDeepDiff, true)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("a deferred deep read must not fail the request, got %d", res.StatusCode)
	}
	if len(resp.Verdicts) == 0 {
		t.Error("shallow verdicts must be returned when the deep read defers")
	}
	ds := resp.Stats.DeepScan
	if ds == nil || ds.Status != apitypes.DeepStatusDeferred {
		t.Fatalf("deep_scan.status = %+v, want deferred", ds)
	}
	if ds.Ran {
		t.Error("deferred must report ran: false")
	}
	if ds.Reason != "backend busy" || ds.Windows != 2 || ds.WindowsScanned != 0 {
		t.Errorf("deferred stats not carried through: %+v", ds)
	}
	if ds.Error != "" {
		t.Errorf("deferral is not an error, got %q", ds.Error)
	}
}

func TestCheck_DeepPartialKeepsDiscoveriesAndSaysSo(t *testing.T) {
	deep := &fakeDeepScanner{result: llm.DeepResult{
		Status: llm.DeepPartial, Reason: "backend busy",
		Windows: 2, WindowsScanned: 1, Calls: 1,
		Candidates: []llm.DeepCandidate{{Value: deepURLPassword, Kind: "credential", Confidence: 0.9, Reason: "x"}},
	}}
	srv := newDeepTestServer(t, deep)
	defer srv.Close()

	_, resp := postDeepCheck(t, srv, apiDeepDiff, true)
	ds := resp.Stats.DeepScan
	if ds == nil || ds.Status != apitypes.DeepStatusPartial {
		t.Fatalf("status = %+v, want partial", ds)
	}
	if !ds.Ran || ds.WindowsScanned != 1 || ds.Windows != 2 {
		t.Errorf("partial stats: %+v", ds)
	}
	if len(resp.Discoveries) != 1 {
		t.Errorf("discoveries from scanned windows must be returned on partial, got %d", len(resp.Discoveries))
	}
}

func TestCheck_DeepSkippedPassesReasonThrough(t *testing.T) {
	deep := &fakeDeepScanner{result: llm.DeepResult{Status: llm.DeepSkipped, Reason: "require_findings"}}
	srv := newDeepTestServer(t, deep)
	defer srv.Close()

	_, resp := postDeepCheck(t, srv, apiDeepDiff, true)
	ds := resp.Stats.DeepScan
	if ds == nil || ds.Status != apitypes.DeepStatusSkipped || ds.Reason != "require_findings" || ds.Ran {
		t.Errorf("skipped stats = %+v", ds)
	}
}

func TestCheck_DeepStatusForDisabledAndFailed(t *testing.T) {
	srv := newDeepTestServer(t, nil)
	_, resp := postDeepCheck(t, srv, apiDeepDiff, true)
	srv.Close()
	if resp.Stats.DeepScan == nil || resp.Stats.DeepScan.Status != apitypes.DeepStatusDisabled {
		t.Errorf("disabled: %+v", resp.Stats.DeepScan)
	}

	srv = newDeepTestServer(t, &fakeDeepScanner{err: errors.New("boom")})
	defer srv.Close()
	res, resp := postDeepCheck(t, srv, apiDeepDiff, true)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("failed deep read must not fail the request, got %d", res.StatusCode)
	}
	ds := resp.Stats.DeepScan
	if ds == nil || ds.Status != apitypes.DeepStatusFailed || ds.Error == "" || ds.Ran {
		t.Errorf("failed: %+v", ds)
	}
}

func TestCheck_FailedDeepRetainsAttemptAccounting(t *testing.T) {
	deep := &fakeDeepScanner{err: errors.New("model response truncated after 2 attempts"), result: llm.DeepResult{
		Calls: 3, Windows: 2, WindowsScanned: 1, Latency: 25 * time.Millisecond,
		Candidates: []llm.DeepCandidate{{Value: deepURLPassword, Kind: "credential", Confidence: 1, Reason: "literal"}},
	}}
	srv := newDeepTestServer(t, deep)
	defer srv.Close()
	response, body := postDeepCheck(t, srv, apiDeepDiff, true)
	stats := body.Stats.DeepScan
	if response.StatusCode != http.StatusOK || stats.Status != "failed" || stats.Ran || stats.Calls != 3 || stats.WindowsScanned != 1 || stats.LatencyMs != 25 {
		t.Fatalf("failure accounting: %+v", stats)
	}
	if len(body.Discoveries) != 0 {
		t.Fatal("partial candidates from a failed scan must not appear as complete discoveries")
	}
}

// deepURLCandidate is the grounded candidate the review tests feed in.
func deepURLCandidate() *fakeDeepScanner {
	return &fakeDeepScanner{result: llm.DeepResult{
		Status:     llm.DeepComplete,
		Candidates: []llm.DeepCandidate{{Value: deepURLPassword, Kind: "credential", Confidence: 1, Reason: "deep read"}},
		Calls:      1,
		Windows:    1,
	}}
}

func TestCheck_DeepDiscoveryCarriesFingerprint(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	srv := newDeepFingerprintTestServer(t, deepURLCandidate(), &fakeAdjudicator{}, false, types.FingerprintConfig{Key: key, Version: "v1"},
		types.ClientConfig{Name: "panopticon", Token: panopticonToken, Fingerprints: true})
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/check?deep=1", strings.NewReader(apiDeepDiff))
	req.Header.Set("Content-Type", "text/x-diff")
	req.Header.Set("Authorization", "Bearer "+panopticonToken)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var resp apitypes.CheckResponse
	if err := json.NewDecoder(res.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Discoveries) != 1 {
		t.Fatalf("want one discovery, got %+v", resp.Discoveries)
	}
	if resp.Discoveries[0].Fingerprint == "" {
		t.Error("a deep discovery must carry a fingerprint when a key is set")
	}
}

func TestCheck_DeepReviewDismissalDropsDiscovery(t *testing.T) {
	adj := &fakeAdjudicator{review: func(ds []llm.Discovery) (llm.ReviewResult, error) {
		return llm.ReviewResult{Admitted: true, Dismissed: len(ds), Calls: 1}, nil
	}}
	srv := newDeepReviewTestServer(t, deepURLCandidate(), adj, true)
	defer srv.Close()

	_, resp := postDeepCheck(t, srv, apiDeepDiff, true)
	if len(adj.reviewed) != 1 {
		t.Fatalf("the grounded discovery must go to review, reviewed %d", len(adj.reviewed))
	}
	if len(resp.Discoveries) != 0 {
		t.Errorf("a dismissed discovery must not be reported: %+v", resp.Discoveries)
	}
	ds := resp.Stats.DeepScan
	if ds.Status != apitypes.DeepStatusComplete || ds.ReviewDismissed != 1 || ds.Discovered != 0 || ds.Calls != 2 {
		t.Errorf("stats = %+v, want complete, review_dismissed 1, discovered 0, calls 2", ds)
	}
}

func TestCheck_DeepReviewConfirmationKeepsDiscovery(t *testing.T) {
	adj := &fakeAdjudicator{review: func(ds []llm.Discovery) (llm.ReviewResult, error) {
		kept := ds[0]
		kept.Confidence, kept.Reason = 0.8, "password in a request URL"
		return llm.ReviewResult{Admitted: true, Kept: []llm.Discovery{kept}}, nil
	}}
	srv := newDeepReviewTestServer(t, deepURLCandidate(), adj, true)
	defer srv.Close()

	_, resp := postDeepCheck(t, srv, apiDeepDiff, true)
	if len(resp.Discoveries) != 1 {
		t.Fatalf("a confirmed discovery must be reported, got %d", len(resp.Discoveries))
	}
	if d := resp.Discoveries[0]; d.Confidence != 0.8 || d.Reason != "password in a request URL" {
		t.Errorf("discovery must carry the review's judgement: %+v", d)
	}
	if resp.Stats.DeepScan.Discovered != 1 {
		t.Errorf("Discovered = %d, want 1", resp.Stats.DeepScan.Discovered)
	}
}

// A discovery nobody reviewed is withheld, and the status says so: an
// empty discoveries[] under partial is not a clean diff.
func TestCheck_DeepReviewNotAdmittedWithholds(t *testing.T) {
	adj := &fakeAdjudicator{review: func([]llm.Discovery) (llm.ReviewResult, error) {
		return llm.ReviewResult{}, nil
	}}
	srv := newDeepReviewTestServer(t, deepURLCandidate(), adj, true)
	defer srv.Close()

	_, resp := postDeepCheck(t, srv, apiDeepDiff, true)
	ds := resp.Stats.DeepScan
	if len(resp.Discoveries) != 0 || ds.Status != apitypes.DeepStatusPartial || ds.Reason != "review deferred" || ds.ReviewWithheld != 1 {
		t.Errorf("want withheld under partial/review deferred, got discoveries=%d stats=%+v", len(resp.Discoveries), ds)
	}
}

func TestCheck_DeepReviewUnansweredWithholds(t *testing.T) {
	adj := &fakeAdjudicator{review: func(ds []llm.Discovery) (llm.ReviewResult, error) {
		return llm.ReviewResult{Admitted: true, Withheld: len(ds)}, nil
	}}
	srv := newDeepReviewTestServer(t, deepURLCandidate(), adj, true)
	defer srv.Close()

	_, resp := postDeepCheck(t, srv, apiDeepDiff, true)
	ds := resp.Stats.DeepScan
	if len(resp.Discoveries) != 0 || ds.Status != apitypes.DeepStatusPartial || ds.Reason != "review incomplete" || ds.ReviewWithheld != 1 {
		t.Errorf("want withheld under partial/review incomplete, got discoveries=%d stats=%+v", len(resp.Discoveries), ds)
	}
}

func TestCheck_DeepReviewFailureDoesNotFailRequest(t *testing.T) {
	adj := &fakeAdjudicator{review: func([]llm.Discovery) (llm.ReviewResult, error) {
		return llm.ReviewResult{Admitted: true}, errors.New("backend exploded")
	}}
	srv := newDeepReviewTestServer(t, deepURLCandidate(), adj, true)
	defer srv.Close()

	res, resp := postDeepCheck(t, srv, apiDeepDiff, true)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("a review failure must not fail the request, status %d", res.StatusCode)
	}
	ds := resp.Stats.DeepScan
	if len(resp.Discoveries) != 0 || ds.Status != apitypes.DeepStatusFailed || !strings.HasPrefix(ds.Error, "review: ") {
		t.Errorf("want failed with review error and no discoveries, got discoveries=%d stats=%+v", len(resp.Discoveries), ds)
	}
	if len(resp.Verdicts) != 1 {
		t.Errorf("verdicts[] must stand alone, got %d", len(resp.Verdicts))
	}
}

func TestCheck_DeepReviewOffSkipsReview(t *testing.T) {
	adj := &fakeAdjudicator{}
	srv := newDeepReviewTestServer(t, deepURLCandidate(), adj, false)
	defer srv.Close()

	_, resp := postDeepCheck(t, srv, apiDeepDiff, true)
	if len(adj.reviewed) != 0 || len(resp.Discoveries) != 1 {
		t.Errorf("review off must report grounded discoveries unreviewed: reviewed=%d discoveries=%d", len(adj.reviewed), len(resp.Discoveries))
	}
}

const fingerprintTestKey = "0123456789abcdef0123456789abcdef"

// fingerprintDiff adds the same AWS key in two files.
const fingerprintDiff = `diff --git a/a.env b/a.env
index aaaaaaa..bbbbbbb 100644
--- a/a.env
+++ b/a.env
@@ -1,2 +1,3 @@
 A=1
 B=2
+AWS_KEY="AKIAIOSFODNN7ABCDEFG"
diff --git a/b/c.yml b/b/c.yml
index aaaaaaa..bbbbbbb 100644
--- a/b/c.yml
+++ b/b/c.yml
@@ -8,2 +8,3 @@
 x: 1
 y: 2
+aws_key: "AKIAIOSFODNN7ABCDEFG"
`

func postFingerprintDiff(t *testing.T, srv *httptest.Server) ([]byte, apitypes.CheckResponse) {
	t.Helper()
	resp, err := http.Post(srv.URL+"/check", "text/x-diff", strings.NewReader(fingerprintDiff))
	if err != nil {
		t.Fatalf("POST /check: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, raw)
	}
	var out apitypes.CheckResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return raw, out
}

// fingerprintClient is a client allowed fingerprints.
func fingerprintClient(c *types.Config) {
	c.Server.Clients = []types.ClientConfig{{Name: "panopticon", Token: panopticonToken, Fingerprints: true}}
}

func postAsFingerprintClient(t *testing.T, srv *httptest.Server) apitypes.CheckResponse {
	t.Helper()
	code, raw := postAs(t, srv, panopticonToken)
	if code != http.StatusOK {
		t.Fatalf("status=%d body=%s", code, raw)
	}
	var out apitypes.CheckResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return out
}

func TestCheck_FingerprintSameValueTwoPlaces(t *testing.T) {
	srv := newTestServerWith(t, &fakeAdjudicator{}, fakeReachability{ready: true}, func(c *types.Config) {
		c.Fingerprint = types.FingerprintConfig{Key: []byte(fingerprintTestKey), Version: "v1"}
		fingerprintClient(c)
	}, nil)
	defer srv.Close()

	out := postAsFingerprintClient(t, srv)
	if len(out.Verdicts) != 2 {
		t.Fatalf("got %d verdicts, want 2: %+v", len(out.Verdicts), out.Verdicts)
	}
	a, b := out.Verdicts[0], out.Verdicts[1]
	if a.ID == b.ID {
		t.Errorf("ids equal: %q", a.ID)
	}
	if a.Fingerprint == "" || a.Fingerprint != b.Fingerprint {
		t.Errorf("fingerprints %q and %q, want equal and non-empty", a.Fingerprint, b.Fingerprint)
	}
}

func TestCheck_NoKeyNoFingerprint(t *testing.T) {
	srv := newTestServer(t, &fakeAdjudicator{})
	defer srv.Close()

	raw, out := postFingerprintDiff(t, srv)
	if len(out.Verdicts) == 0 {
		t.Fatal("no verdicts")
	}
	if strings.Contains(string(raw), `"fingerprint"`) {
		t.Errorf("response has a fingerprint key without a configured key: %s", raw)
	}
}

func TestCheck_FingerprintNotInAudit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	aw, err := audit.New(types.AuditConfig{Enabled: true, Path: path})
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	srv := newTestServerWith(t, &fakeAdjudicator{}, fakeReachability{ready: true}, func(c *types.Config) {
		c.Fingerprint = types.FingerprintConfig{Key: []byte(fingerprintTestKey), Version: "v1"}
		c.Observability.Audit = types.AuditConfig{Enabled: true, Path: path}
		fingerprintClient(c)
	}, aw)
	defer srv.Close()

	out := postAsFingerprintClient(t, srv)
	fp := out.Verdicts[0].Fingerprint
	if fp == "" {
		t.Fatal("no fingerprint in the response")
	}
	logged, err := os.ReadFile(path)
	if err != nil || len(logged) == 0 {
		t.Fatalf("audit log: %v (%d bytes)", err, len(logged))
	}
	for _, bad := range []string{"fingerprint", fp, fingerprintTestKey, "AKIAIOSFODNN7ABCDEFG"} {
		if strings.Contains(string(logged), bad) {
			t.Errorf("audit line contains %q", bad)
		}
	}
}

func tooLargeServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := newTestServerWith(t, &fakeAdjudicator{}, fakeReachability{ready: true},
		func(c *types.Config) { c.Server.MaxBodyBytes = 1024 }, nil)
	t.Cleanup(srv.Close)
	return srv
}

func postStatus(t *testing.T, srv *httptest.Server, ct string, body []byte) (int, string) {
	t.Helper()
	resp, err := http.Post(srv.URL+"/check", ct, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestCheck_TooLargeReturns413(t *testing.T) {
	srv := tooLargeServer(t)
	if code, body := postStatus(t, srv, "text/x-diff", bytes.Repeat([]byte("a"), 1025)); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("1025 bytes: status %d, want 413 (%s)", code, body)
	} else if !strings.Contains(body, `"error"`) {
		t.Errorf("no error body: %s", body)
	}
	if code, _ := postStatus(t, srv, "text/x-diff", bytes.Repeat([]byte("a"), 1024)); code == http.StatusRequestEntityTooLarge {
		t.Fatalf("exactly 1024 bytes must be accepted, got 413")
	}
}

func TestCheck_TooLargeJSONReturns413(t *testing.T) {
	srv := tooLargeServer(t)
	mk := func(n int) []byte {
		const frame = `{"diff":""}`
		return []byte(`{"diff":"` + strings.Repeat("a", n-len(frame)) + `"}`)
	}
	if code, body := postStatus(t, srv, "application/json", mk(1025)); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("1025 bytes: status %d, want 413 (%s)", code, body)
	}
	if code, _ := postStatus(t, srv, "application/json", mk(1024)); code == http.StatusRequestEntityTooLarge {
		t.Fatalf("exactly 1024 bytes must be accepted, got 413")
	}
}

const (
	panopticonToken = "panopticon-token-0123456789"
	watcherToken    = "watcher-token-0123456789"
	legacyToken     = "legacy-token-0123456789"
)

// newClientsServer has a fingerprint key, one client allowed
// fingerprints, one plain client and the legacy auth_token.
func newClientsServer(t *testing.T, aw audit.Writer, auditPath string) *httptest.Server {
	t.Helper()
	srv := newTestServerWith(t, &fakeAdjudicator{}, fakeReachability{ready: true}, func(c *types.Config) {
		c.Fingerprint = types.FingerprintConfig{Key: []byte(fingerprintTestKey), Version: "v1"}
		c.Server.AuthToken = legacyToken
		c.Server.Clients = []types.ClientConfig{
			{Name: "panopticon", Token: panopticonToken, Fingerprints: true},
			{Name: "gitlab-watcher", Token: watcherToken},
		}
		if auditPath != "" {
			c.Observability.Audit = types.AuditConfig{Enabled: true, Path: auditPath}
		}
	}, aw)
	t.Cleanup(srv.Close)
	return srv
}

func postAs(t *testing.T, srv *httptest.Server, token string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/check", strings.NewReader(fingerprintDiff))
	req.Header.Set("Content-Type", "text/x-diff")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

func TestClients_FingerprintsOnlyForClientsAllowedThem(t *testing.T) {
	srv := newClientsServer(t, nil, "")
	for _, tc := range []struct {
		name, token string
		want        bool
	}{
		{"fingerprint client", panopticonToken, true},
		{"plain client", watcherToken, false},
		{"legacy auth_token", legacyToken, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, raw := postAs(t, srv, tc.token)
			if code != http.StatusOK {
				t.Fatalf("status=%d body=%s", code, raw)
			}
			var out apitypes.CheckResponse
			if err := json.Unmarshal(raw, &out); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if len(out.Verdicts) == 0 {
				t.Fatal("no verdicts")
			}
			if got := strings.Contains(string(raw), `"fingerprint"`); got != tc.want {
				t.Errorf("fingerprint in response = %v, want %v: %s", got, tc.want, raw)
			}
			if tc.want && out.Verdicts[0].Fingerprint == "" {
				t.Error("empty fingerprint")
			}
		})
	}
}

func TestClients_WrongOrMissingTokenIs401(t *testing.T) {
	srv := newClientsServer(t, nil, "")
	for _, token := range []string{"", "wrong-token", panopticonToken + "x", panopticonToken[:10]} {
		if code, raw := postAs(t, srv, token); code != http.StatusUnauthorized {
			t.Errorf("token %q: status=%d, want 401 (%s)", token, code, raw)
		}
	}
}

func TestClients_DeepDiscoveryFingerprintGated(t *testing.T) {
	srv := newDeepFingerprintTestServer(t, deepURLCandidate(), &fakeAdjudicator{}, false,
		types.FingerprintConfig{Key: []byte(fingerprintTestKey), Version: "v1"},
		types.ClientConfig{Name: "panopticon", Token: panopticonToken, Fingerprints: true},
		types.ClientConfig{Name: "gitlab-watcher", Token: watcherToken})
	defer srv.Close()
	for token, want := range map[string]bool{panopticonToken: true, watcherToken: false} {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/check?deep=1", strings.NewReader(apiDeepDiff))
		req.Header.Set("Content-Type", "text/x-diff")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		var out apitypes.CheckResponse
		if err := json.Unmarshal(raw, &out); err != nil || len(out.Discoveries) != 1 {
			t.Fatalf("want one discovery: %v %s", err, raw)
		}
		if got := out.Discoveries[0].Fingerprint != ""; got != want {
			t.Errorf("discovery fingerprint = %v, want %v", got, want)
		}
	}
}

func TestClients_NameInAuditAndLogNotToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	aw, err := audit.New(types.AuditConfig{Enabled: true, Path: path})
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	var logs bytes.Buffer
	prev := log.Logger
	log.Logger = zerolog.New(&logs)
	t.Cleanup(func() { log.Logger = prev })

	srv := newClientsServer(t, aw, path)
	if code, raw := postAs(t, srv, watcherToken); code != http.StatusOK {
		t.Fatalf("status=%d body=%s", code, raw)
	}
	logged, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("audit log: %v", err)
	}
	if !strings.Contains(string(logged), `"client":"gitlab-watcher"`) {
		t.Errorf("audit line lacks the client name: %s", logged)
	}
	if !strings.Contains(logs.String(), `"client":"gitlab-watcher"`) {
		t.Errorf("log line lacks the client name: %s", logs.String())
	}
	for _, out := range []string{string(logged), logs.String()} {
		for _, tok := range []string{watcherToken, panopticonToken, legacyToken} {
			if strings.Contains(out, tok) {
				t.Errorf("a token reached the audit or the log")
			}
		}
	}
}

func TestClients_NoTokensStaysOpenWithoutFingerprints(t *testing.T) {
	srv := newTestServerWith(t, &fakeAdjudicator{}, fakeReachability{ready: true}, func(c *types.Config) {
		c.Fingerprint = types.FingerprintConfig{Key: []byte(fingerprintTestKey), Version: "v1"}
	}, nil)
	defer srv.Close()
	code, raw := postAs(t, srv, "")
	if code != http.StatusOK {
		t.Fatalf("status=%d, want 200 with no tokens configured", code)
	}
	if strings.Contains(string(raw), `"fingerprint"`) {
		t.Errorf("an unauthenticated caller got fingerprints: %s", raw)
	}
}

func TestClients_OnlyClientsNoLegacy(t *testing.T) {
	srv := newTestServerWith(t, &fakeAdjudicator{}, fakeReachability{ready: true}, func(c *types.Config) {
		c.Server.Clients = []types.ClientConfig{{Name: "panopticon", Token: panopticonToken, Fingerprints: true}}
	}, nil)
	defer srv.Close()
	if code, _ := postAs(t, srv, ""); code != http.StatusUnauthorized {
		t.Errorf("clients declared without auth_token must still require a token, got %d", code)
	}
	if code, _ := postAs(t, srv, panopticonToken); code != http.StatusOK {
		t.Errorf("declared client refused: %d", code)
	}
}
