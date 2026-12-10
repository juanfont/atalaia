package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/juanfont/atalaia/apitypes"
	"github.com/juanfont/atalaia/internal/detector"
	"github.com/juanfont/atalaia/internal/history"
	"github.com/juanfont/atalaia/internal/llm"
	"github.com/juanfont/atalaia/internal/sweeps"
	"github.com/juanfont/atalaia/internal/types"
)

const (
	portalToken = "portal-token-0123456789abcdefghijklmnop"
	otherToken  = "other-token-0123456789abcdefghijklmnopq"
	plainToken  = "plain-token-0123456789abcdefghijklmnopq"
	sweptValue  = "pw-very-secret-1"
)

func testBundle(t *testing.T) []byte {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	run := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid", "GIT_CONFIG_GLOBAL=/dev/null")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	run("init", "-q", "-b", "main")
	_ = os.WriteFile(filepath.Join(dir, "a.txt"), []byte("x\n"), 0o644)
	run("add", "-A")
	run("commit", "-q", "-m", "c")
	p := filepath.Join(t.TempDir(), "r.bundle")
	run("bundle", "create", "-q", p, "--all")
	b, _ := os.ReadFile(p)
	return b
}

// fakeSweep returns one confirmed finding whose reason quotes the value.
func fakeSweep(gate chan struct{}) sweeps.RunFunc {
	return func(ctx context.Context, repo *history.Repo, _ sweeps.Progress) ([]sweeps.Finding, sweeps.Stats, error) {
		if gate != nil {
			select {
			case <-gate:
			case <-ctx.Done():
				return nil, sweeps.Stats{}, ctx.Err()
			}
		}
		in := true
		v := &sweeps.Value{Match: sweptValue,
			Detections: []detector.Detection{{DetectorName: "gitleaks", Rule: "generic"}},
			Introduced: sweeps.Located{Commit: history.Commit{Hash: repo.Tips[0], When: time.Date(2025, 3, 1, 10, 0, 0, 0, time.UTC)}, File: "cfg.env", Line: 3}}
		return []sweeps.Finding{{Value: v, ID: "abc123", Verdict: llm.VerdictConfirmed, Confidence: 0.9,
			Reason: "looks real: " + sweptValue, InHead: &in}}, sweeps.Stats{Findings: 1, Reviewed: 1}, nil
	}
}

func newSweepServer(t *testing.T, enabled bool, run sweeps.RunFunc) *httptest.Server {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "sweeps")
	_ = os.Mkdir(dir, 0o700)
	scfg := types.SweepsConfig{Enabled: enabled, Dir: dir, MaxBundleBytes: 64 << 10, MaxObjectBytes: 1 << 20, MaxRunning: 1, QueueMax: 2,
		MaxRuntime: time.Hour, LLMOutageMax: time.Hour, UploadTimeout: time.Minute, ResultGrace: time.Hour, ResultTTL: time.Hour}
	cfg := &types.Config{
		Fingerprint: types.FingerprintConfig{Key: bytes.Repeat([]byte{7}, 32), Version: "v1"},
		Server: types.ServerConfig{MaxBodyBytes: 1 << 20, Sweeps: scfg, Clients: []types.ClientConfig{
			{Name: "portal", Token: portalToken, Fingerprints: true, Sweeps: true},
			{Name: "other", Token: otherToken, Sweeps: true},
			{Name: "plain", Token: plainToken},
		}},
		Detectors: types.DetectorsConfig{Enabled: []string{"gitleaks"}},
		LLM:       types.LLMConfig{Model: "test-model"},
	}
	var mgr *sweeps.Manager
	if enabled {
		mgr = sweeps.NewManager(scfg, run, sweeps.ManagerOptions{})
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(func() { cancel(); mgr.Wait() })
		mgr.Start(ctx)
	}
	router := mux.NewRouter()
	if _, err := NewApp(context.Background(), Deps{Config: cfg, Adjudicator: &fakeAdjudicator{},
		Reachability: fakeReachability{ready: true}, Sweeps: mgr, Version: "test", Router: router}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)
	return srv
}

func sweepReq(t *testing.T, srv *httptest.Server, method, path, token, ctype string, body []byte) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, srv.URL+path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

func submit(t *testing.T, srv *httptest.Server, token string) apitypes.SweepResponse {
	t.Helper()
	resp, body := sweepReq(t, srv, "POST", "/sweeps", token, "application/x-git-bundle", testBundle(t))
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST /sweeps = %d %s", resp.StatusCode, body)
	}
	var sr apitypes.SweepResponse
	_ = json.Unmarshal(body, &sr)
	if sr.SweepID == "" || sr.Status != "queued" {
		t.Fatalf("response = %s", body)
	}
	return sr
}

func pollDone(t *testing.T, srv *httptest.Server, token, id string) (apitypes.SweepResponse, []byte) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, body := sweepReq(t, srv, "GET", "/sweeps/"+id, token, "", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET = %d %s", resp.StatusCode, body)
		}
		var sr apitypes.SweepResponse
		_ = json.Unmarshal(body, &sr)
		if sr.Status == "done" || sr.Status == "failed" {
			return sr, body
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("sweep never finished")
	return apitypes.SweepResponse{}, nil
}

func TestSweeps_RoundTrip(t *testing.T) {
	srv := newSweepServer(t, true, fakeSweep(nil))
	sr := submit(t, srv, portalToken)
	got, body := pollDone(t, srv, portalToken, sr.SweepID)
	if got.Status != "done" || len(got.Verdicts) != 1 || got.Stats == nil {
		t.Fatalf("response = %s", body)
	}
	v := got.Verdicts[0]
	if len(v.Commit) != 40 || v.CommittedAt.IsZero() || v.InHead == nil || !*v.InHead ||
		v.File != "cfg.env" || v.Line != 3 || v.MatchPreview == "" || v.Verdict.Verdict != "confirmed" {
		t.Fatalf("verdict = %+v", v)
	}
	if v.Fingerprint == "" {
		t.Fatal("fingerprints client got no fingerprint")
	}
	if strings.Contains(string(body), sweptValue) {
		t.Fatalf("raw value in response: %s", body)
	}
}

func TestSweeps_FingerprintOnlyWhenAllowed(t *testing.T) {
	srv := newSweepServer(t, true, fakeSweep(nil))
	sr := submit(t, srv, otherToken)
	got, _ := pollDone(t, srv, otherToken, sr.SweepID)
	if len(got.Verdicts) != 1 || got.Verdicts[0].Fingerprint != "" {
		t.Fatalf("verdicts = %+v", got.Verdicts)
	}
}

func TestSweeps_RequiresSweepsClient(t *testing.T) {
	srv := newSweepServer(t, true, fakeSweep(nil))
	resp, _ := sweepReq(t, srv, "POST", "/sweeps", plainToken, "application/x-git-bundle", testBundle(t))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	resp, _ = sweepReq(t, srv, "POST", "/sweeps", "nope", "application/x-git-bundle", testBundle(t))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad token status = %d, want 401", resp.StatusCode)
	}
}

func TestSweeps_OtherClient404(t *testing.T) {
	srv := newSweepServer(t, true, fakeSweep(make(chan struct{})))
	sr := submit(t, srv, portalToken)
	for _, m := range []string{"GET", "DELETE"} {
		resp, _ := sweepReq(t, srv, m, "/sweeps/"+sr.SweepID, otherToken, "", nil)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s by another client = %d, want 404", m, resp.StatusCode)
		}
	}
	resp, _ := sweepReq(t, srv, "GET", "/sweeps/"+strings.Repeat("0", 32), portalToken, "", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown id = %d", resp.StatusCode)
	}
}

func TestSweeps_WrongContentType415(t *testing.T) {
	srv := newSweepServer(t, true, fakeSweep(nil))
	resp, _ := sweepReq(t, srv, "POST", "/sweeps", portalToken, "application/json", testBundle(t))
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("status = %d, want 415", resp.StatusCode)
	}
}

func TestSweeps_TooLarge413AndBad400(t *testing.T) {
	srv := newSweepServer(t, true, fakeSweep(nil))
	big := append(testBundle(t), bytes.Repeat([]byte{0}, 128<<10)...)
	resp, _ := sweepReq(t, srv, "POST", "/sweeps", portalToken, "application/x-git-bundle", big)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", resp.StatusCode)
	}
	resp, _ = sweepReq(t, srv, "POST", "/sweeps", portalToken, "application/x-git-bundle", []byte("not a bundle"))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
}

func TestSweeps_DisabledNoRoutes(t *testing.T) {
	srv := newSweepServer(t, false, nil)
	resp, _ := sweepReq(t, srv, "POST", "/sweeps", portalToken, "application/x-git-bundle", []byte("x"))
	if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want the route absent", resp.StatusCode)
	}
}

func TestSweeps_DeleteCancels(t *testing.T) {
	srv := newSweepServer(t, true, fakeSweep(make(chan struct{})))
	sr := submit(t, srv, portalToken)
	resp, _ := sweepReq(t, srv, "DELETE", "/sweeps/"+sr.SweepID, portalToken, "", nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE = %d", resp.StatusCode)
	}
	resp, _ = sweepReq(t, srv, "GET", "/sweeps/"+sr.SweepID, portalToken, "", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET after DELETE = %d, want 404", resp.StatusCode)
	}
}

func TestSweeps_SlowUploadOutlastsServerTimeouts(t *testing.T) {
	srv := newSweepServer(t, true, fakeSweep(nil))
	// Rebuild the listener with tight server timeouts, as in production.
	handler := srv.Config.Handler
	srv.Close()
	slow := httptest.NewUnstartedServer(handler)
	slow.Config.ReadTimeout = 200 * time.Millisecond
	slow.Config.WriteTimeout = 200 * time.Millisecond
	slow.Start()
	t.Cleanup(slow.Close)

	b := testBundle(t)
	pr, pw := io.Pipe()
	go func() {
		for i := 0; i < len(b); i += len(b)/6 + 1 {
			time.Sleep(100 * time.Millisecond)
			_, _ = pw.Write(b[i:min(len(b), i+len(b)/6+1)])
		}
		_ = pw.Close()
	}()
	req, _ := http.NewRequest("POST", slow.URL+"/sweeps", pr)
	req.Header.Set("Authorization", "Bearer "+portalToken)
	req.Header.Set("Content-Type", "application/x-git-bundle")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("slow upload = %d %s", resp.StatusCode, body)
	}
}

func TestSweeps_StalledUploadIsCut(t *testing.T) {
	old := uploadIdle
	uploadIdle = 150 * time.Millisecond
	t.Cleanup(func() { uploadIdle = old })
	srv := newSweepServer(t, true, fakeSweep(nil))
	b := testBundle(t)
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write(b[:len(b)/2])
		time.Sleep(time.Second) // stall well past the idle limit
		_, _ = pw.Write(b[len(b)/2:])
		_ = pw.Close()
	}()
	req, _ := http.NewRequest("POST", srv.URL+"/sweeps", pr)
	req.Header.Set("Authorization", "Bearer "+portalToken)
	req.Header.Set("Content-Type", "application/x-git-bundle")
	start := time.Now()
	resp, err := http.DefaultClient.Do(req)
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode == http.StatusAccepted {
			t.Fatal("a stalled upload was accepted")
		}
	}
	if time.Since(start) > 900*time.Millisecond {
		t.Fatalf("stalled upload held for %s", time.Since(start))
	}
}
