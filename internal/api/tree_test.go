package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/juanfont/atalaia/apitypes"
	"github.com/juanfont/atalaia/internal/audit"
	"github.com/juanfont/atalaia/internal/detector"
	"github.com/juanfont/atalaia/internal/llm"
	"github.com/juanfont/atalaia/internal/tree"
	"github.com/juanfont/atalaia/internal/types"
)

type multipartFile struct {
	name    string
	content string
}

// buildTreeMultipart writes a multipart/form-data body preserving the exact
// raw filename string (including directory separators or invalid paths).
func buildTreeMultipart(t *testing.T, files []multipartFile) (*bytes.Buffer, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, f := range files {
		h := make(textproto.MIMEHeader)
		h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename="%s"`, f.name))
		h.Set("Content-Type", "application/octet-stream")
		part, err := mw.CreatePart(h)
		if err != nil {
			t.Fatalf("CreatePart(%q): %v", f.name, err)
		}
		if _, err := io.WriteString(part, f.content); err != nil {
			t.Fatalf("write part(%q): %v", f.name, err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart: %v", err)
	}
	return &buf, mw.FormDataContentType()
}

func newTreeTestServer(t *testing.T, adj Adjudicator, dets []detector.Detector, tweak func(*types.Config), aw audit.Writer) (*httptest.Server, *tree.Store) {
	t.Helper()
	store, err := tree.OpenUnchecked(t.TempDir())
	if err != nil {
		t.Fatalf("OpenUnchecked: %v", err)
	}
	cfg := &types.Config{
		Server: types.ServerConfig{
			MaxBodyBytes: 1 << 20,
			Tree: types.TreeConfig{
				Dir:         store.Dir(),
				MaxFiles:    2000,
				MaxInflight: 1,
			},
		},
		Detectors: types.DetectorsConfig{Enabled: []string{"gitleaks"}},
		LLM:       types.LLMConfig{Model: "test-model"},
	}
	if tweak != nil {
		tweak(cfg)
	}
	if dets == nil {
		g, err := detector.NewGitleaks(cfg.Detectors.Gitleaks)
		if err != nil {
			t.Fatalf("NewGitleaks: %v", err)
		}
		dets = []detector.Detector{g}
	}

	router := mux.NewRouter()
	if _, err := NewApp(context.Background(), Deps{
		Config:       cfg,
		Detectors:    dets,
		Adjudicator:  adj,
		Reachability: fakeReachability{ready: true},
		Audit:        aw,
		TreeStore:    store,
		Version:      "test",
		Router:       router,
	}); err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	return httptest.NewServer(router), store
}

func assertStoreEmpty(t *testing.T, store *tree.Store) {
	t.Helper()
	entries, err := os.ReadDir(store.Dir())
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", store.Dir(), err)
	}
	if len(entries) != 0 {
		t.Errorf("scratch store %q not empty: found %d leftover entries", store.Dir(), len(entries))
	}
}

func generateTreePEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: der,
	}))
}

func TestScanTree_DisabledWhenNoStore(t *testing.T) {
	srv := newTestServer(t, &fakeAdjudicator{})
	defer srv.Close()

	body, ct := buildTreeMultipart(t, []multipartFile{{name: "a.txt", content: "hello"}})
	resp, err := http.Post(srv.URL+"/scan/tree", ct, body)
	if err != nil {
		t.Fatalf("POST /scan/tree: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status=%d, want 404 when tree mode is disabled", resp.StatusCode)
	}
}

func TestScanTree_FiveCopiesOneFingerprintAndAuthGating(t *testing.T) {
	fpKey := []byte("0123456789abcdef0123456789abcdef")
	allowedTok := "allowed-client-token-0123456789abcdef"
	deniedTok := "denied-client-token-0123456789abcdef0"
	const rawSecret = "AKIA1234ABCDEFGHIJKL"

	adj := &fakeAdjudicator{
		adjudicate: func(deduped []detector.DedupedFinding) (llm.AdjudicateResult, error) {
			vs := make([]llm.Verdict, len(deduped))
			for i, d := range deduped {
				vs[i] = llm.Verdict{
					FindingID:  d.ID,
					Verdict:    llm.VerdictConfirmed,
					Confidence: 0.9,
					Reason:     "key " + d.Match + " is hardcoded",
				}
			}
			return llm.AdjudicateResult{
				Result: llm.Result{Verdicts: vs, LLMInvoked: true, LLMCalls: 1},
			}, nil
		},
	}

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	aw, err := audit.NewFileWriter(auditPath)
	if err != nil {
		t.Fatalf("audit writer: %v", err)
	}
	defer aw.Close()

	srv, store := newTreeTestServer(t, adj, nil, func(cfg *types.Config) {
		cfg.Fingerprint = types.FingerprintConfig{Key: fpKey, Version: "v1"}
		cfg.Server.Clients = []types.ClientConfig{
			{Name: "panopticon", Token: allowedTok, Fingerprints: true},
			{Name: "watcher", Token: deniedTok, Fingerprints: false},
		}
	}, aw)
	defer srv.Close()

	files := []multipartFile{
		{name: "env/dev/aws.env", content: "AWS_KEY=" + rawSecret + "\n"},
		{name: "env/qa/aws.env", content: "# qa\nAWS_KEY=" + rawSecret + "\n"},
		{name: "env/stage/aws.env", content: "# 1\n# 2\nAWS_KEY=" + rawSecret + "\n"},
		{name: "env/prod/aws.env", content: "# 1\n# 2\n# 3\nAWS_KEY=" + rawSecret + "\n"},
		{name: "backup/aws.env", content: "# 1\n# 2\n# 3\n# 4\nAWS_KEY=" + rawSecret + "\n"},
	}

	// Unauthenticated request must return 401.
	{
		body, ct := buildTreeMultipart(t, files)
		resp, err := http.Post(srv.URL+"/scan/tree", ct, body)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated status=%d, want 401", resp.StatusCode)
		}
		assertStoreEmpty(t, store)
	}

	// Client allowed fingerprints gets 5 verdicts, 5 distinct locations, 1 shared fingerprint.
	{
		body, ct := buildTreeMultipart(t, files)
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/scan/tree", body)
		req.Header.Set("Content-Type", ct)
		req.Header.Set("Authorization", "Bearer "+allowedTok)
		req.Header.Set("X-Request-ID", "tree-req-1")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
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
		if out.RequestID != "tree-req-1" {
			t.Errorf("request_id=%q, want tree-req-1", out.RequestID)
		}
		if out.Discoveries != nil || out.Stats.DeepScan != nil {
			t.Errorf("tree scan must not emit discoveries or deep_scan stats")
		}
		if len(out.Verdicts) != 5 {
			t.Fatalf("got %d verdicts, want 5", len(out.Verdicts))
		}
		seenIDs := map[string]bool{}
		seenLocs := map[string]int{}
		var sharedFP string
		for _, v := range out.Verdicts {
			if seenIDs[v.ID] {
				t.Errorf("duplicate verdict id %q", v.ID)
			}
			seenIDs[v.ID] = true
			seenLocs[v.File] = v.Line
			if v.Fingerprint == "" {
				t.Fatalf("missing fingerprint for allowed client")
			}
			if sharedFP == "" {
				sharedFP = v.Fingerprint
			} else if v.Fingerprint != sharedFP {
				t.Errorf("fingerprints differ: %q vs %q", v.Fingerprint, sharedFP)
			}
			if strings.Contains(v.MatchPreview, rawSecret) {
				t.Errorf("match_preview leaked raw secret: %q", v.MatchPreview)
			}
			if strings.Contains(v.Reason, rawSecret) {
				t.Errorf("reason was not scrubbed: %q", v.Reason)
			}
		}
		if seenLocs["env/dev/aws.env"] != 1 || seenLocs["backup/aws.env"] != 5 {
			t.Errorf("unexpected locations: %v", seenLocs)
		}
		assertStoreEmpty(t, store)
	}

	// Client without fingerprints capability gets no fingerprint field.
	{
		body, ct := buildTreeMultipart(t, files[:1])
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/scan/tree", body)
		req.Header.Set("Content-Type", ct)
		req.Header.Set("Authorization", "Bearer "+deniedTok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status=%d body=%s", resp.StatusCode, raw)
		}
		if strings.Contains(string(raw), `"fingerprint"`) {
			t.Errorf("fingerprint leaked to disallowed client: %s", raw)
		}
		assertStoreEmpty(t, store)
	}

	// Audit log must count files and tree_bytes and contain no raw secret.
	f, err := os.Open(auditPath)
	if err != nil {
		t.Fatalf("open audit log: %v", err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		t.Fatal("expected audit line")
	}
	line := sc.Text()
	if strings.Contains(line, rawSecret) {
		t.Errorf("audit line leaked raw secret: %s", line)
	}
	var entry audit.Entry
	if err := json.Unmarshal([]byte(line), &entry); err != nil {
		t.Fatalf("unmarshal audit: %v", err)
	}
	if entry.Files != 5 || entry.TreeBytes == 0 || entry.Client != "panopticon" {
		t.Errorf("unexpected audit entry: files=%d tree_bytes=%d client=%q", entry.Files, entry.TreeBytes, entry.Client)
	}
}

func TestScanTree_InvalidPathsReturn400AndCleanUp(t *testing.T) {
	srv, store := newTreeTestServer(t, &fakeAdjudicator{}, nil, nil, nil)
	defer srv.Close()

	badCases := [][]multipartFile{
		{{name: "/etc/passwd", content: "x"}},
		{{name: "../escape.txt", content: "x"}},
		{{name: "a/../b.txt", content: "x"}},
		{{name: "a//b.txt", content: "x"}},
		{{name: "a/b/", content: "x"}},
		{{name: "a.txt", content: "1"}, {name: "a.txt", content: "2"}},
		{{name: "a", content: "1"}, {name: "a/b", content: "2"}},
		{{name: "bad\nname.txt", content: "x"}},
	}
	for i, files := range badCases {
		body, ct := buildTreeMultipart(t, files)
		resp, err := http.Post(srv.URL+"/scan/tree", ct, body)
		if err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("case %d (%+v): status=%d, want 400", i, files, resp.StatusCode)
		}
		assertStoreEmpty(t, store)
	}
}

func TestScanTree_CapsReturn413AndCleanUp(t *testing.T) {
	srv, store := newTreeTestServer(t, &fakeAdjudicator{}, nil, func(cfg *types.Config) {
		cfg.Server.MaxBodyBytes = 1024
		cfg.Server.Tree.MaxFiles = 2
	}, nil)
	defer srv.Close()

	// Too many files -> 413 with message saying to split.
	{
		body, ct := buildTreeMultipart(t, []multipartFile{
			{name: "a.txt", content: "1"},
			{name: "b.txt", content: "2"},
			{name: "c.txt", content: "3"},
		})
		resp, err := http.Post(srv.URL+"/scan/tree", ct, body)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Errorf("too many files: status=%d, want 413; body=%s", resp.StatusCode, raw)
		}
		if !strings.Contains(string(raw), "split") {
			t.Errorf("413 message should tell caller to split: %s", raw)
		}
		assertStoreEmpty(t, store)
	}

	// Body over max_body_bytes -> 413.
	{
		body, ct := buildTreeMultipart(t, []multipartFile{
			{name: "big.txt", content: strings.Repeat("A", 2048)},
		})
		resp, err := http.Post(srv.URL+"/scan/tree", ct, body)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Errorf("oversize body: status=%d, want 413", resp.StatusCode)
		}
		assertStoreEmpty(t, store)
	}
}

type blockingTreeDetector struct {
	started  chan struct{}
	release  chan struct{}
	inflight atomic.Int32
	maxSeen  atomic.Int32
	err      error
}

func (b *blockingTreeDetector) Name() string { return "blocking" }
func (b *blockingTreeDetector) Scan(context.Context, []byte) ([]detector.Finding, error) {
	return nil, nil
}
func (b *blockingTreeDetector) ScanTree(ctx context.Context, _ detector.TreeInput) ([]detector.Finding, error) {
	cur := b.inflight.Add(1)
	for {
		old := b.maxSeen.Load()
		if cur <= old || b.maxSeen.CompareAndSwap(old, cur) {
			break
		}
	}
	defer b.inflight.Add(-1)

	if b.started != nil {
		select {
		case b.started <- struct{}{}:
		default:
		}
	}
	select {
	case <-b.release:
		return nil, b.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestScanTree_CleanupOnCancelAndErrorAndMaxInflight(t *testing.T) {
	// Cancelled request still cleans up its scratch directory.
	{
		bd := &blockingTreeDetector{started: make(chan struct{}, 1), release: make(chan struct{})}
		srv, store := newTreeTestServer(t, &fakeAdjudicator{}, []detector.Detector{bd}, nil, nil)
		defer srv.Close()

		ctx, cancel := context.WithCancel(context.Background())
		body, ct := buildTreeMultipart(t, []multipartFile{{name: "a.txt", content: "x"}})
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/scan/tree", body)
		req.Header.Set("Content-Type", ct)

		done := make(chan struct{})
		go func() {
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				resp.Body.Close()
			}
			close(done)
		}()

		<-bd.started
		cancel()
		<-done

		// Wait briefly for server handler defer cleanup to complete.
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			entries, _ := os.ReadDir(store.Dir())
			if len(entries) == 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		assertStoreEmpty(t, store)
	}

	// Detector error cleans up and returns 503.
	{
		bd := &blockingTreeDetector{release: make(chan struct{}), err: errors.New("boom")}
		close(bd.release)
		srv, store := newTreeTestServer(t, &fakeAdjudicator{}, []detector.Detector{bd}, nil, nil)
		defer srv.Close()

		body, ct := buildTreeMultipart(t, []multipartFile{{name: "a.txt", content: "x"}})
		resp, err := http.Post(srv.URL+"/scan/tree", ct, body)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Errorf("detector error status=%d, want 503", resp.StatusCode)
		}
		assertStoreEmpty(t, store)
	}

	// MaxInflight=1 bounds concurrent tree scans to 1 at a time.
	{
		bd := &blockingTreeDetector{started: make(chan struct{}, 4), release: make(chan struct{})}
		srv, store := newTreeTestServer(t, &fakeAdjudicator{}, []detector.Detector{bd}, func(cfg *types.Config) {
			cfg.Server.Tree.MaxInflight = 1
		}, nil)
		defer srv.Close()

		var wg sync.WaitGroup
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				body, ct := buildTreeMultipart(t, []multipartFile{{name: "a.txt", content: "x"}})
				resp, err := http.Post(srv.URL+"/scan/tree", ct, body)
				if err == nil {
					resp.Body.Close()
				}
			}()
		}

		<-bd.started
		time.Sleep(40 * time.Millisecond)
		if got := bd.maxSeen.Load(); got != 1 {
			t.Errorf("max concurrent tree scans = %d, want 1", got)
		}
		close(bd.release)
		wg.Wait()
		assertStoreEmpty(t, store)
	}
}

func TestScanTree_IntegrationWithRealDetectors(t *testing.T) {
	if _, err := exec.LookPath("trufflehog"); err != nil {
		t.Skip("trufflehog not on PATH")
	}

	g, err := detector.NewGitleaks(types.GitleaksConfig{})
	if err != nil {
		t.Fatalf("NewGitleaks: %v", err)
	}
	th := detector.NewTrufflehog(types.TrufflehogConfig{Binary: "trufflehog"})

	fpKey := []byte("0123456789abcdef0123456789abcdef")
	tok := "integration-client-token-0123456789abc"
	srv, store := newTreeTestServer(t, &fakeAdjudicator{}, []detector.Detector{g, th}, func(cfg *types.Config) {
		cfg.Fingerprint = types.FingerprintConfig{Key: fpKey, Version: "v1"}
		cfg.Server.Clients = []types.ClientConfig{
			{Name: "panopticon", Token: tok, Fingerprints: true},
		}
	}, nil)
	defer srv.Close()

	pemKey := generateTreePEM(t)
	files := []multipartFile{
		{name: "a/key.pem", content: "# header\n" + pemKey},
		{name: "b/key.pem", content: "# 1\n# 2\n" + pemKey},
	}
	body, ct := buildTreeMultipart(t, files)
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/scan/tree", body)
	req.Header.Set("Content-Type", ct)
	req.Header.Set("Authorization", "Bearer "+tok)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /scan/tree: %v", err)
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
	if len(out.Verdicts) < 2 {
		t.Fatalf("want verdicts for both files, got %+v", out.Verdicts)
	}
	seenFiles := map[string]int{}
	for _, v := range out.Verdicts {
		seenFiles[v.File] = v.Line
		if v.Fingerprint == "" {
			t.Errorf("missing fingerprint on %+v", v)
		}
	}
	if seenFiles["a/key.pem"] != 2 || seenFiles["b/key.pem"] != 3 {
		t.Errorf("locations = %v, want a/key.pem:2 and b/key.pem:3", seenFiles)
	}
	assertStoreEmpty(t, store)
}
