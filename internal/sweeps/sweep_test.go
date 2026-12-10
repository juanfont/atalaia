package sweeps

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/atalaia/internal/detector"
	"github.com/juanfont/atalaia/internal/history"
	"github.com/juanfont/atalaia/internal/llm"
)

type fakeAdj struct {
	diffs [][]byte
	fail  bool
}

func (f *fakeAdj) AdjudicateSweep(_ context.Context, diff []byte, deduped []detector.DedupedFinding, _ llm.SweepOptions) (llm.AdjudicateResult, []string, error) {
	f.diffs = append(f.diffs, diff)
	var res llm.AdjudicateResult
	var unrev []string
	for _, d := range deduped {
		if f.fail {
			unrev = append(unrev, d.ID)
			continue
		}
		res.Verdicts = append(res.Verdicts, llm.Verdict{FindingID: d.ID, Verdict: llm.VerdictConfirmed, Confidence: 0.9, Reason: "real"})
	}
	res.LLMCalls = 1
	res.LLMLatency = time.Millisecond
	return res, unrev, nil
}

func runCfg() Config {
	return Config{MaxCommits: 1000, MaxCommitDiffBytes: 1 << 20, MaxFindings: 100, MaxPromptTokens: 8000, DetectTimeout: 10 * time.Second}
}

func runOn(t *testing.T, repo *history.Repo, adj Adjudicator, cfg Config) ([]Finding, Stats) {
	t.Helper()
	fs, st, err := Run(context.Background(), repo, []detector.Detector{secretDet()}, adj, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	return fs, st
}

func TestRun_DeletedSecretReportedNotInHead(t *testing.T) {
	dir := buildRepo(t, []step{
		{Files: map[string]string{"a.txt": "SECRET_E\n"}},
		{Files: map[string]string{"a.txt": "clean\n"}},
	})
	repo, cs := openRepo(t, dir)
	fs, _ := runOn(t, repo, &fakeAdj{}, runCfg())
	if len(fs) != 1 {
		t.Fatalf("findings = %+v", fs)
	}
	f := fs[0]
	if f.Verdict != llm.VerdictConfirmed || f.InHead == nil || *f.InHead {
		t.Fatalf("finding = %+v", f)
	}
	want := detector.FindingID(detector.Finding{File: "a.txt", Line: 1, Match: "SECRET_E"})
	if f.ID != want || f.Value.Introduced.Commit.Hash != cs[0].Hash {
		t.Fatalf("id=%s commit=%s", f.ID, f.Value.Introduced.Commit.Hash)
	}
}

func TestRun_StillPresentInHead(t *testing.T) {
	repo, _ := openRepo(t, buildRepo(t, []step{{Files: map[string]string{"a.txt": "SECRET_H\n"}}}))
	fs, _ := runOn(t, repo, &fakeAdj{}, runCfg())
	if len(fs) != 1 || fs[0].InHead == nil || !*fs[0].InHead {
		t.Fatalf("findings = %+v", fs)
	}
}

func TestRun_OneCallPerIntroducingCommit(t *testing.T) {
	repo, cs := openRepo(t, buildRepo(t, []step{
		{Files: map[string]string{"a.txt": "SECRET_1\nSECRET_2\n"}},
		{Files: map[string]string{"b.txt": "SECRET_3\n"}},
	}))
	adj := &fakeAdj{}
	runOn(t, repo, adj, runCfg())
	if len(adj.diffs) != 2 {
		t.Fatalf("calls = %d, want 2", len(adj.diffs))
	}
	first := string(adj.diffs[0])
	if !strings.Contains(first, "+++ b/a.txt") || strings.Contains(first, "b.txt") || strings.Contains(first, cs[0].Hash.String()) {
		t.Fatalf("first call's diff:\n%s", first)
	}
}

func TestRun_MaxFindingsTruncates(t *testing.T) {
	repo, _ := openRepo(t, buildRepo(t, []step{
		{Files: map[string]string{"a.txt": "SECRET_T1\n"}},
		{Files: map[string]string{"b.txt": "SECRET_T2\n"}},
	}))
	cfg := runCfg()
	cfg.MaxFindings = 1
	fs, st := runOn(t, repo, &fakeAdj{}, cfg)
	if len(fs) != 2 || !st.Truncated {
		t.Fatalf("findings=%d truncated=%v", len(fs), st.Truncated)
	}
	if fs[0].Value.Match != "SECRET_T1" || fs[0].Verdict != llm.VerdictConfirmed || fs[1].Verdict != VerdictUnreviewed {
		t.Fatalf("findings = %+v %+v", fs[0], fs[1])
	}
	if st.Reviewed != 1 || st.Unreviewed != 1 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestRun_FailedModelCallIsUnreviewed(t *testing.T) {
	repo, _ := openRepo(t, buildRepo(t, []step{{Files: map[string]string{"a.txt": "SECRET_F\n"}}}))
	fs, st := runOn(t, repo, &fakeAdj{fail: true}, runCfg())
	if len(fs) != 1 || fs[0].Verdict != VerdictUnreviewed || st.Unreviewed != 1 {
		t.Fatalf("findings = %+v stats = %+v", fs, st)
	}
}

func TestRun_NoHead(t *testing.T) {
	dir := buildRepo(t, []step{{Files: map[string]string{"a.txt": "SECRET_N\n"}}})
	b := filepath.Join(t.TempDir(), "r.bundle")
	git(t, dir, "bundle", "create", "-q", b, "refs/heads/main")
	repo, err := history.Open(b, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fs, st := runOn(t, repo, &fakeAdj{}, runCfg())
	if len(fs) != 1 || fs[0].InHead != nil || !st.HeadMissing {
		t.Fatalf("findings = %+v stats = %+v", fs, st)
	}
}

func TestRun_ProgressReported(t *testing.T) {
	repo, _ := openRepo(t, buildRepo(t, []step{
		{Files: map[string]string{"a.txt": "x\n"}},
		{Files: map[string]string{"a.txt": "SECRET_P\n"}},
	}))
	var lastDone, lastTotal, lastFindings int
	_, _, err := Run(context.Background(), repo, []detector.Detector{secretDet()}, &fakeAdj{}, runCfg(),
		func(done, total, findings int) { lastDone, lastTotal, lastFindings = done, total, findings })
	if err != nil {
		t.Fatal(err)
	}
	if lastTotal != 2 || lastDone != 2 || lastFindings != 1 {
		t.Fatalf("progress = %d/%d findings %d", lastDone, lastTotal, lastFindings)
	}
}

func TestRun_TooManyCommitsFails(t *testing.T) {
	repo, _ := openRepo(t, buildRepo(t, []step{{Files: map[string]string{"a.txt": "1\n"}}, {Files: map[string]string{"a.txt": "2\n"}}}))
	cfg := runCfg()
	cfg.MaxCommits = 1
	if _, _, err := Run(context.Background(), repo, nil, &fakeAdj{}, cfg, nil); err == nil {
		t.Fatal("want an error past max_commits")
	}
}

func TestRun_InHeadUnknownWhenHeadFilesSkipped(t *testing.T) {
	repo, _ := openRepo(t, buildRepo(t, []step{
		{Files: map[string]string{"a.txt": "SECRET_K\n"}},
		{Files: map[string]string{"a.txt": "", "big.txt": strings.Repeat("y", 4096)}},
	}))
	cfg := runCfg()
	cfg.HeadFileMax = 1024
	fs, st := runOn(t, repo, &fakeAdj{}, cfg)
	if len(fs) != 1 || fs[0].InHead != nil || !st.HeadIncomplete {
		t.Fatalf("in_head = %v, incomplete = %v; want unknown", fs[0].InHead, st.HeadIncomplete)
	}
}

// outage is a model that is down until up is set.
type outage struct {
	mu sync.Mutex
	up bool
}

func (o *outage) ready() bool { o.mu.Lock(); defer o.mu.Unlock(); return o.up }
func (o *outage) set(up bool) { o.mu.Lock(); o.up = up; o.mu.Unlock() }

type downAdj struct {
	o *outage
	fakeAdj
}

func (d *downAdj) AdjudicateSweep(ctx context.Context, diff []byte, deduped []detector.DedupedFinding, opt llm.SweepOptions) (llm.AdjudicateResult, []string, error) {
	d.fail = !d.o.ready()
	return d.fakeAdj.AdjudicateSweep(ctx, diff, deduped, opt)
}

func TestRun_PausesWhileModelDown(t *testing.T) {
	repo, _ := openRepo(t, buildRepo(t, []step{{Files: map[string]string{"a.txt": "SECRET_O\n"}}}))
	o := &outage{}
	go func() { time.Sleep(200 * time.Millisecond); o.set(true) }()
	cfg := runCfg()
	cfg.Ready, cfg.OutageMax, cfg.PollEvery = o.ready, 5*time.Second, 10*time.Millisecond
	fs, _ := runOn(t, repo, &downAdj{o: o}, cfg)
	if len(fs) != 1 || fs[0].Verdict != llm.VerdictConfirmed {
		t.Fatalf("findings = %+v, want reviewed once the model is back", fs)
	}
}

func TestRun_ModelDownMidCallRetriesAfterRecovery(t *testing.T) {
	repo, _ := openRepo(t, buildRepo(t, []step{{Files: map[string]string{"a.txt": "SECRET_M\n"}}}))
	o := &outage{up: true}
	calls := 0
	adj := &flakyAdj{onCall: func() bool {
		calls++
		if calls == 1 {
			o.set(false)
			go func() { time.Sleep(100 * time.Millisecond); o.set(true) }()
			return false
		}
		return true
	}}
	cfg := runCfg()
	cfg.Ready, cfg.OutageMax, cfg.PollEvery = o.ready, 5*time.Second, 10*time.Millisecond
	fs, _ := runOn(t, repo, adj, cfg)
	if len(fs) != 1 || fs[0].Verdict != llm.VerdictConfirmed || calls != 2 {
		t.Fatalf("findings = %+v calls = %d", fs, calls)
	}
}

func TestRun_FailsAfterOutageMax(t *testing.T) {
	repo, _ := openRepo(t, buildRepo(t, []step{{Files: map[string]string{"a.txt": "SECRET_Z\n"}}}))
	o := &outage{}
	cfg := runCfg()
	cfg.Ready, cfg.OutageMax, cfg.PollEvery = o.ready, 100*time.Millisecond, 10*time.Millisecond
	_, _, err := Run(context.Background(), repo, []detector.Detector{secretDet()}, &downAdj{o: o}, cfg, nil)
	if !errors.Is(err, ErrModelUnreachable) {
		t.Fatalf("err = %v, want ErrModelUnreachable", err)
	}
}

// flakyAdj succeeds or leaves everything unreviewed per onCall.
type flakyAdj struct{ onCall func() bool }

func (f *flakyAdj) AdjudicateSweep(_ context.Context, _ []byte, deduped []detector.DedupedFinding, _ llm.SweepOptions) (llm.AdjudicateResult, []string, error) {
	ok := f.onCall()
	var res llm.AdjudicateResult
	var unrev []string
	for _, d := range deduped {
		if !ok {
			unrev = append(unrev, d.ID)
			continue
		}
		res.Verdicts = append(res.Verdicts, llm.Verdict{FindingID: d.ID, Verdict: llm.VerdictConfirmed, Confidence: 0.9})
	}
	return res, unrev, nil
}
