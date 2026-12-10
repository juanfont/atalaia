// Package sweeps scans a repository's whole history: detectors over
// every commit's diff, one finding per secret at the commit that
// introduced it, model review at idle priority, and background jobs
// to run it all.
package sweeps

import (
	"context"
	"sort"
	"time"

	"github.com/juanfont/atalaia/internal/detector"
	"github.com/juanfont/atalaia/internal/history"
	"github.com/juanfont/atalaia/internal/llm"
)

// VerdictUnreviewed marks a finding the model did not judge: its call
// failed, its commit's diff was unavailable, or it was past
// max_findings.
const VerdictUnreviewed = "unreviewed"

// Adjudicator is the model seam; *llm.Adjudicator implements it.
type Adjudicator interface {
	AdjudicateSweep(ctx context.Context, diff []byte, deduped []detector.DedupedFinding, opt llm.SweepOptions) (llm.AdjudicateResult, []string, error)
}

// Finding is one secret's result. ID is detector.FindingID over the
// introducing commit's file, line and value. InHead is nil when the
// bundle has no HEAD.
type Finding struct {
	Value      *Value
	ID         string
	Verdict    string
	Confidence float64
	Reason     string
	InHead     *bool
}

type Stats struct {
	DetectStats
	RefsUsed    int
	RefsSkipped int
	Merges      int
	Findings    int
	Reviewed    int
	Unreviewed  int
	LLMCalls    int
	LLMTime     time.Duration
	Truncated   bool
	HeadMissing bool
	// HeadIncomplete: some HEAD files were too large to search, so a
	// value not found there has in_head unknown, not false.
	HeadIncomplete bool
}

// Progress reports commits walked, total commits and findings so far.
type Progress func(done, total, findings int)

type Config struct {
	MaxCommits         int
	MaxCommitDiffBytes int
	MaxFindings        int
	MaxPromptTokens    int
	DetectTimeout      time.Duration
	// Retries and Backoff for failed model calls; defaults 2 and 2s.
	Retries int
	Backoff time.Duration
	// HeadFileMax caps each HEAD file searched for in_head; default
	// 64 MiB.
	HeadFileMax int64
	// Ready reports whether the model is reachable. When set, review
	// waits while it is false, up to OutageMax, then the sweep fails
	// with ErrModelUnreachable. PollEvery defaults to 5s.
	Ready     func() bool
	OutageMax time.Duration
	PollEvery time.Duration
}

// waitReady blocks while the model is unreachable, up to OutageMax.
func (c Config) waitReady(ctx context.Context) error {
	if c.Ready == nil || c.Ready() {
		return nil
	}
	every := c.PollEvery
	if every <= 0 {
		every = 5 * time.Second
	}
	deadline := time.Now().Add(c.OutageMax)
	t := time.NewTicker(every)
	defer t.Stop()
	for !c.Ready() {
		if time.Now().After(deadline) {
			return ErrModelUnreachable
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	return nil
}

const defaultHeadFileMax = 64 << 20

// Run sweeps one opened repository.
func Run(ctx context.Context, repo *history.Repo, dets []detector.Detector, adj Adjudicator, cfg Config, progress Progress) ([]Finding, Stats, error) {
	st := Stats{RefsUsed: len(repo.Header.Refs) - repo.SkippedRefs, RefsSkipped: repo.SkippedRefs}
	commits, err := repo.Commits(cfg.MaxCommits)
	if err != nil {
		return nil, st, err
	}
	pos := make(map[string]int, len(commits))
	for i, c := range commits {
		pos[c.Hash.String()] = i
		if c.Merge {
			st.Merges++
		}
	}
	dcfg := DetectConfig{BatchBytes: 4 << 20, MaxCommitDiffBytes: cfg.MaxCommitDiffBytes, Timeout: cfg.DetectTimeout}
	if progress != nil {
		dcfg.Progress = func(done, total, findings int) { progress(done, total, findings) }
	}
	values, dst, err := Detect(ctx, repo, commits, dets, dcfg)
	st.DetectStats = dst
	if err != nil {
		return nil, st, err
	}
	sort.SliceStable(values, func(i, j int) bool {
		a, b := values[i].Introduced, values[j].Introduced
		if pa, pb := pos[a.Commit.Hash.String()], pos[b.Commit.Hash.String()]; pa != pb {
			return pa < pb
		}
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})

	findings := make([]Finding, len(values))
	for i, v := range values {
		findings[i] = Finding{
			Value:   v,
			ID:      detector.FindingID(detector.Finding{File: v.Introduced.File, Line: v.Introduced.Line, Match: v.Match}),
			Verdict: VerdictUnreviewed,
			Reason:  "over server.sweeps.max_findings",
		}
	}
	review := len(findings)
	if cfg.MaxFindings > 0 && review > cfg.MaxFindings {
		review = cfg.MaxFindings
		st.Truncated = true
	}
	if err := adjudicate(ctx, repo, adj, cfg, findings[:review], &st); err != nil {
		return nil, st, err
	}
	if err := markInHead(ctx, repo, cfg, findings, &st); err != nil {
		return nil, st, err
	}
	st.Findings = len(findings)
	for _, f := range findings {
		if f.Verdict == VerdictUnreviewed {
			st.Unreviewed++
		} else {
			st.Reviewed++
		}
	}
	return findings, st, nil
}

func adjudicate(ctx context.Context, repo *history.Repo, adj Adjudicator, cfg Config, findings []Finding, st *Stats) error {
	opt := llm.SweepOptions{MaxPromptTokens: cfg.MaxPromptTokens, Retries: cfg.Retries, Backoff: cfg.Backoff}
	if opt.Retries == 0 {
		opt.Retries = 2
	}
	if opt.Backoff == 0 {
		opt.Backoff = 2 * time.Second
	}
	// findings are in walk order, so each commit's are contiguous.
	for start := 0; start < len(findings); {
		c := findings[start].Value.Introduced.Commit
		end := start
		for end < len(findings) && findings[end].Value.Introduced.Commit.Hash == c.Hash {
			end++
		}
		group := findings[start:end]
		start = end

		diff, skipped, err := repo.PlainDiff(c, defaultSearchBytes)
		if err != nil || skipped {
			for i := range group {
				group[i].Reason = "commit diff unavailable for review"
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		}
		deduped := make([]detector.DedupedFinding, len(group))
		for i, f := range group {
			v := f.Value
			deduped[i] = detector.DedupedFinding{ID: f.ID, File: v.Introduced.File, Line: v.Introduced.Line,
				Match: v.Match, Detections: v.Detections, AnyVerified: v.AnyVerified}
		}
		if err := cfg.waitReady(ctx); err != nil {
			return err
		}
		res, unreviewed, err := adj.AdjudicateSweep(ctx, diff, deduped, opt)
		if err != nil {
			return err
		}
		if len(unreviewed) > 0 && cfg.Ready != nil && !cfg.Ready() {
			// The model went down during the call: wait for it, then
			// review what failed once more.
			if err := cfg.waitReady(ctx); err != nil {
				return err
			}
			failed := map[string]bool{}
			for _, id := range unreviewed {
				failed[id] = true
			}
			var again []detector.DedupedFinding
			for _, d := range deduped {
				if failed[d.ID] {
					again = append(again, d)
				}
			}
			res2, unrev2, err := adj.AdjudicateSweep(ctx, diff, again, opt)
			if err != nil {
				return err
			}
			res.Verdicts = append(res.Verdicts, res2.Verdicts...)
			res.LLMCalls += res2.LLMCalls
			res.LLMLatency += res2.LLMLatency
			unreviewed = unrev2
		}
		st.LLMCalls += res.LLMCalls
		st.LLMTime += res.LLMLatency
		byID := map[string]llm.Verdict{}
		for _, v := range res.Verdicts {
			byID[v.FindingID] = v
		}
		failed := map[string]bool{}
		for _, id := range unreviewed {
			failed[id] = true
		}
		for i := range group {
			f := &group[i]
			if v, ok := byID[f.ID]; ok && !failed[f.ID] {
				f.Verdict, f.Confidence, f.Reason = v.Verdict, v.Confidence, v.Reason
				continue
			}
			f.Reason = "model call failed"
		}
	}
	return nil
}

func markInHead(ctx context.Context, repo *history.Repo, cfg Config, findings []Finding, st *Stats) error {
	if len(findings) == 0 {
		return nil
	}
	vals := make([]string, len(findings))
	for i, f := range findings {
		vals[i] = f.Value.Match
	}
	limit := cfg.HeadFileMax
	if limit <= 0 {
		limit = defaultHeadFileMax
	}
	m := newMatcher(vals)
	present := map[string]bool{}
	ok, skipped, err := repo.EachHeadFile(ctx, limit, func(content string) error {
		m.find(content, func(v string, _ int) {
			present[v] = true
			m.remove(v)
		})
		return nil
	})
	if err != nil {
		return err
	}
	if !ok {
		st.HeadMissing = true
		return nil
	}
	st.HeadIncomplete = skipped > 0
	for i := range findings {
		in := present[findings[i].Value.Match]
		if !in && st.HeadIncomplete {
			continue
		}
		findings[i].InHead = &in
	}
	return nil
}
