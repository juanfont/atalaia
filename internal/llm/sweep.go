package llm

import (
	"context"
	"errors"
	"time"

	"github.com/juanfont/atalaia/internal/detector"
)

// SweepOptions tunes AdjudicateSweep.
type SweepOptions struct {
	// MaxPromptTokens caps each call's input, below the context budget,
	// so a sweep holds the slot only briefly.
	MaxPromptTokens int
	// Retries after a failed call, with Backoff doubling each time.
	Retries int
	Backoff time.Duration
}

// AdjudicateSweep decides verdicts for findings from one commit of a
// history sweep, with that commit's diff as context. Every call takes
// the LLM slot at idle priority, one call at a time, so /check and
// /scan/tree always go first. A call that still fails after Retries is
// not an error: its finding IDs are returned as unreviewed. Only ctx
// cancellation fails the whole call.
func (a *Adjudicator) AdjudicateSweep(ctx context.Context, diff []byte, deduped []detector.DedupedFinding, opt SweepOptions) (AdjudicateResult, []string, error) {
	idx := buildFileIndex(diff)
	verdicts, llmBound := splitShortCircuits(idx, deduped)
	if len(llmBound) == 0 {
		return AdjudicateResult{Result: Result{Verdicts: verdicts}}, nil, nil
	}

	cb := a.cfg.ContextBudget
	input := cb.InputTokens
	if opt.MaxPromptTokens > 0 && (input <= 0 || opt.MaxPromptTokens < input) {
		input = opt.MaxPromptTokens
	}
	packed := packBatches(llmBound, idx, cb.FindingContextLines, input, cb.OutputTokens)
	batches := make([]PromptData, len(packed))
	for i, b := range packed {
		batches[i] = PromptData{Findings: b}
	}
	batches = capFindingsPerBatch(batches, a.cfg.MaxFindingsPerCall)

	var (
		llmVerdicts []Verdict
		unreviewed  []string
		res         Result
	)
	for i, batch := range batches {
		parsed, err := a.sweepBatch(ctx, batch, i, len(batches), opt, &res)
		if err != nil {
			if ctx.Err() != nil {
				return AdjudicateResult{}, nil, ctx.Err()
			}
			for _, f := range batch.Findings {
				unreviewed = append(unreviewed, f.ID)
			}
			continue
		}
		llmVerdicts = append(llmVerdicts, parsed...)
	}

	// Findings of failed batches stay out of mergeAndFill, which would
	// otherwise fill them with a conservative "confirmed".
	skip := map[string]bool{}
	for _, id := range unreviewed {
		skip[id] = true
	}
	var reviewed []detector.DedupedFinding
	for _, f := range llmBound {
		if !skip[f.ID] {
			reviewed = append(reviewed, f)
		}
	}
	res.Verdicts = append(verdicts, mergeAndFill(reviewed, llmVerdicts)...)
	res.LLMInvoked = true
	return AdjudicateResult{Result: res}, unreviewed, nil
}

func (a *Adjudicator) sweepBatch(ctx context.Context, batch PromptData, i, n int, opt SweepOptions, res *Result) ([]Verdict, error) {
	backoff := opt.Backoff
	var lastErr error
	for attempt := 0; attempt <= opt.Retries; attempt++ {
		if attempt > 0 && backoff > 0 {
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			backoff *= 2
		}
		if err := a.sem.AcquireIdle(ctx); err != nil {
			return nil, err
		}
		parsed, calls, latency, err := a.adjudicateBatch(ctx, batch, i, n)
		a.sem.Release()
		res.LLMCalls += calls
		res.LLMLatency += latency
		if err == nil {
			return parsed, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no attempt made")
	}
	return nil, lastErr
}
