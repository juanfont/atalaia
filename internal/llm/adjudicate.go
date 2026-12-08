package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/juanfont/atalaia/internal/detector"
	"github.com/juanfont/atalaia/internal/metrics"
	"github.com/juanfont/atalaia/internal/types"
)

// Adjudicator owns the LLM client, the prompt template, the queue
// semaphore, and the short-circuit policy. One instance per process.
type Adjudicator struct {
	cfg      types.LLMConfig
	client   ChatCompleter
	prompt   *PromptTemplate
	sem      *Semaphore
	maxCount int
}

// NewAdjudicator constructs an Adjudicator from config. The prompt
// template files referenced by cfg.Profiles[cfg.Profile] must be
// readable at startup or this returns an error.
func NewAdjudicator(cfg types.LLMConfig, client ChatCompleter) (*Adjudicator, error) {
	if client == nil {
		return nil, fmt.Errorf("llm: nil client")
	}
	tmpl, err := LoadPromptTemplate(cfg)
	if err != nil {
		return nil, err
	}
	return &Adjudicator{
		cfg:      cfg,
		client:   client,
		prompt:   tmpl,
		sem:      NewSemaphore(cfg.MaxInflight, cfg.QueueMax),
		maxCount: cfg.MaxFindingsPerRequest,
	}, nil
}

// QueueDepth and Inflight expose the semaphore state for the metrics
// layer (milestone 6).
// Semaphore exposes the shared LLM gate so the deep reader contends
// with adjudication rather than opening a second queue against one
// backend.
func (a *Adjudicator) Semaphore() *Semaphore { return a.sem }

func (a *Adjudicator) QueueDepth() int64 { return a.sem.QueueDepth() }
func (a *Adjudicator) Inflight() int     { return a.sem.Inflight() }

// PromptFingerprint returns the loaded prompt's "profile:hash"
// identifier, so /version can reveal exactly which prompt is live and a
// stale on-disk template is detectable instead of silent.
func (a *Adjudicator) PromptFingerprint() string { return a.prompt.Fingerprint() }

// Probe is a thin pass-through to the underlying client. Used by
// /healthz and `atalaia probe`.
func (a *Adjudicator) Probe(ctx context.Context) error { return a.client.Probe(ctx) }

// AdjudicateResult is the bundle Adjudicate returns. Truncated is true
// when MaxFindingsPerRequest capped the input.
type AdjudicateResult struct {
	Result
	Truncated bool
}

// Adjudicate decides verdicts for every dedup'd finding. Verified and
// sentinel findings are short-circuited; the rest go to the LLM.
//
// Mode selection:
//   - if the diff plus all findings fit the input budget, one LLM call
//     with the whole diff (richer cross-file context).
//   - otherwise per-finding mode: each finding gets ±FindingContextLines
//     of surrounding new-file code, findings are packed into batches
//     that fit the budget, batches go through sequential LLM calls
//     under a single semaphore slot.
//
// The semaphore gates the LLM stage only — short-circuit requests
// never block on it.
func (a *Adjudicator) Adjudicate(ctx context.Context, diff []byte, deduped []detector.DedupedFinding) (AdjudicateResult, error) {
	truncated := false
	if a.maxCount > 0 && len(deduped) > a.maxCount {
		deduped = deduped[:a.maxCount]
		truncated = true
	}

	idx := buildFileIndex(diff)
	verdicts, llmBound := splitShortCircuits(idx, deduped)

	if len(llmBound) == 0 {
		return AdjudicateResult{
			Result:    Result{Verdicts: verdicts, LLMInvoked: false},
			Truncated: truncated,
		}, nil
	}

	if err := a.sem.Acquire(ctx); err != nil {
		return AdjudicateResult{}, err
	}
	defer a.sem.Release()

	res, err := a.adjudicateHeld(ctx, diff, llmBound)
	if err != nil {
		return AdjudicateResult{}, err
	}
	res.Verdicts = append(verdicts, res.Verdicts...)
	return AdjudicateResult{Result: res, Truncated: truncated}, nil
}

// AdjudicateTree decides verdicts for findings from /scan/tree using a
// file index built directly from the uploaded files. Every short-circuit
// (verified, sentinels, JDK truststore default, paired access key ID)
// applies identically to Adjudicate.
//
// Tree batches acquire the LLM semaphore at low priority one batch at a
// time so queued /check push requests always jump ahead between calls
// and are never starved by a multi-batch tree scan.
func (a *Adjudicator) AdjudicateTree(ctx context.Context, files []detector.TreeFile, deduped []detector.DedupedFinding) (AdjudicateResult, error) {
	truncated := false
	if a.maxCount > 0 && len(deduped) > a.maxCount {
		deduped = deduped[:a.maxCount]
		truncated = true
	}

	idx := buildFileIndexFromFiles(files)
	verdicts, llmBound := splitShortCircuits(idx, deduped)
	if len(llmBound) == 0 {
		return AdjudicateResult{
			Result:    Result{Verdicts: verdicts, LLMInvoked: false},
			Truncated: truncated,
		}, nil
	}

	cb := a.cfg.ContextBudget
	packed := packBatches(llmBound, idx, cb.FindingContextLines, cb.InputTokens, cb.OutputTokens)
	batches := make([]PromptData, len(packed))
	for i, b := range packed {
		batches[i] = PromptData{Findings: b}
	}
	batches = capFindingsPerBatch(batches, a.cfg.MaxFindingsPerCall)

	var (
		llmVerdicts  []Verdict
		totalLatency time.Duration
		totalCalls   int
	)
	for i, batch := range batches {
		if err := a.sem.AcquireLow(ctx); err != nil {
			return AdjudicateResult{}, err
		}
		parsed, calls, latency, err := a.adjudicateBatch(ctx, batch, i, len(batches))
		a.sem.Release()
		totalLatency += latency
		totalCalls += calls
		if err != nil {
			return AdjudicateResult{}, err
		}
		llmVerdicts = append(llmVerdicts, parsed...)
	}

	res := Result{
		Verdicts:   append(verdicts, mergeAndFill(llmBound, llmVerdicts)...),
		LLMInvoked: true,
		LLMCalls:   totalCalls,
		LLMLatency: totalLatency,
	}
	return AdjudicateResult{Result: res, Truncated: truncated}, nil
}

func splitShortCircuits(idx fileIndex, deduped []detector.DedupedFinding) (verdicts []Verdict, llmBound []detector.DedupedFinding) {
	verdicts = make([]Verdict, 0, len(deduped))
	for _, d := range deduped {
		if v, ok := shortCircuit(d); ok {
			verdicts = append(verdicts, v)
			continue
		}
		if jdkTruststoreDefault(idx, d.File, d.Line, d.Match) {
			verdicts = append(verdicts, Verdict{
				FindingID:  d.ID,
				Verdict:    VerdictDismissed,
				Confidence: 1.0,
				Reason:     jdkTruststoreDefaultReason,
			})
			continue
		}
		if onlyGenericRules(d.Detections) && pairedAccessKeyID(idx, d.File, d.Line, d.Match) {
			verdicts = append(verdicts, Verdict{
				FindingID:  d.ID,
				Verdict:    VerdictDismissed,
				Confidence: 1.0,
				Reason:     accessKeyIDReason,
			})
			continue
		}
		llmBound = append(llmBound, d)
	}
	return verdicts, llmBound
}

// adjudicateHeld runs the LLM stage for findings that need the model.
// The caller holds a semaphore slot. Every finding comes back with a
// verdict, gap-filled as unreviewed when the model skipped it.
func (a *Adjudicator) adjudicateHeld(ctx context.Context, diff []byte, llmBound []detector.DedupedFinding) (Result, error) {
	cb := a.cfg.ContextBudget
	maxPerCall := a.cfg.MaxFindingsPerCall
	// Single whole-diff call only when the diff fits the input budget AND
	// the finding count is within what the model can answer in one shot.
	// Too many findings in one call and the model drops the tail (no /
	// mismatched ids), which gap-fills to a false "confirmed". Beyond the
	// count, fall through to the per-finding context-window path, which is
	// both token-cheaper and naturally splittable.
	var batches []PromptData
	if fitsSingleCall(diff, llmBound, cb.InputTokens, cb.OutputTokens) &&
		(maxPerCall <= 0 || len(llmBound) <= maxPerCall) {
		batches = []PromptData{{
			Diff:     string(diff),
			Findings: findingsFromDeduped(llmBound),
		}}
	} else {
		idx := buildFileIndex(diff)
		packed := packBatches(llmBound, idx, cb.FindingContextLines, cb.InputTokens, cb.OutputTokens)
		batches = make([]PromptData, len(packed))
		for i, b := range packed {
			batches[i] = PromptData{Findings: b}
		}
	}
	// Belt-and-suspenders: cap by finding count regardless of how the
	// batches were formed (packBatches groups by tokens, not count).
	batches = capFindingsPerBatch(batches, maxPerCall)

	var (
		llmVerdicts  []Verdict
		totalLatency time.Duration
		totalCalls   int
	)
	for i, batch := range batches {
		parsed, calls, latency, err := a.adjudicateBatch(ctx, batch, i, len(batches))
		totalLatency += latency
		totalCalls += calls
		if err != nil {
			return Result{}, err
		}
		llmVerdicts = append(llmVerdicts, parsed...)
	}

	return Result{
		Verdicts:   mergeAndFill(llmBound, llmVerdicts),
		LLMInvoked: true,
		LLMCalls:   totalCalls,
		LLMLatency: totalLatency,
	}, nil
}

func (a *Adjudicator) adjudicateBatch(ctx context.Context, batch PromptData, index, total int) ([]Verdict, int, time.Duration, error) {
	callCtx := ctx
	if a.cfg.RequestTimeout > 0 {
		var cancel func()
		callCtx, cancel = context.WithTimeout(ctx, a.cfg.RequestTimeout)
		defer cancel()
	}

	system, user, err := a.prompt.Render(batch)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("render batch %d/%d: %w", index+1, total, err)
	}

	req := ChatRequest{
		ChatTemplateKwargs:  thinkingParameters(a.cfg.EnableThinking),
		ThinkingTokenBudget: thinkingBudget(a.cfg.EnableThinking, a.cfg.ThinkingTokenBudget),
		Model:               a.cfg.Model,
		Messages: []Message{
			{Role: "system", Content: system},
			{Role: "user", Content: user},
		},
		MaxTokens:   a.cfg.ContextBudget.OutputTokens,
		Temperature: 0,
		// ResponseFormat omitted: vLLM's xgrammar wedges on some
		// small-model + nested-required-fields combinations (see
		// internal-docs/vllm-host.md). The use-tools path (below)
		// is the principled fix for backends that support it.
	}
	if a.cfg.UseTools {
		req.Tools = []Tool{VerdictTool()}
		req.ToolChoice = map[string]any{
			"type":     "function",
			"function": map[string]any{"name": VerdictToolName},
		}
	}

	start := time.Now()
	parsed, calls, err := completeParsed(callCtx, a.client, req, func(msg Message) ([]Verdict, error) {
		if a.cfg.UseTools && len(msg.ToolCalls) > 0 {
			return parseToolCallVerdicts(msg.ToolCalls)
		}
		return parseVerdictResponse(msg.Content)
	})
	latency := time.Since(start)
	if err != nil {
		return nil, calls, latency, fmt.Errorf("llm batch %d/%d: %w", index+1, total, err)
	}
	return parsed, calls, latency, nil
}

// rawVerdict mirrors a single verdict object as it appears on the
// wire. parseVerdictResponse normalizes whatever shape the model
// produced into a []Verdict.
type rawVerdict struct {
	FindingID  string  `json:"finding_id"`
	Verdict    string  `json:"verdict"`
	Confidence float64 `json:"confidence"`
	Reason     string  `json:"reason"`
}

// parseToolCallVerdicts pulls verdicts out of the OpenAI tool_calls
// response shape. The model invokes VerdictToolName with the
// VerdictSchema-shaped arguments as a JSON string; we delegate the
// actual decode to parseVerdictResponse so envelope vs bare-array
// handling stays in one place.
func parseToolCallVerdicts(calls []ToolCall) ([]Verdict, error) {
	if len(calls) == 0 {
		return nil, fmt.Errorf("no tool_calls in response")
	}
	for _, c := range calls {
		if c.Function.Name != VerdictToolName {
			continue
		}
		return parseVerdictResponse(c.Function.Arguments)
	}
	return nil, fmt.Errorf("no %q tool_call in response", VerdictToolName)
}

// parseVerdictResponse decodes the JSON the model produced. It tolerates:
//   - leading / trailing whitespace
//   - a ```json ... ``` fenced code block
//   - the envelope shape {"verdicts":[...]}
//   - a bare top-level array [...] (some models skip the envelope when
//     guided decoding is off)
func parseVerdictResponse(raw string) ([]Verdict, error) {
	body := stripCodeFence(raw)

	var verdicts []rawVerdict
	switch {
	case strings.HasPrefix(body, "["):
		if err := json.Unmarshal([]byte(body), &verdicts); err != nil {
			return nil, err
		}
	case strings.HasPrefix(body, "{"):
		var envelope struct {
			Verdicts []rawVerdict `json:"verdicts"`
		}
		if err := json.Unmarshal([]byte(body), &envelope); err != nil {
			return nil, err
		}
		verdicts = envelope.Verdicts
	default:
		return nil, fmt.Errorf("response is neither a JSON object nor array")
	}

	out := make([]Verdict, len(verdicts))
	for i, v := range verdicts {
		out[i] = Verdict{
			FindingID:  v.FindingID,
			Verdict:    v.Verdict,
			Confidence: v.Confidence,
			Reason:     v.Reason,
		}
	}
	return out, nil
}

// capFindingsPerBatch splits any batch holding more than max findings
// into sequential sub-batches of at most max, preserving the batch's
// Diff. This is internal batching only: every finding still gets a
// verdict, just across more LLM calls whose results merge back into one
// response. max <= 0 disables the cap.
func capFindingsPerBatch(batches []PromptData, max int) []PromptData {
	if max <= 0 {
		return batches
	}
	out := make([]PromptData, 0, len(batches))
	for _, b := range batches {
		if len(b.Findings) <= max {
			out = append(out, b)
			continue
		}
		for s := 0; s < len(b.Findings); s += max {
			e := s + max
			if e > len(b.Findings) {
				e = len(b.Findings)
			}
			out = append(out, PromptData{Diff: b.Diff, Findings: b.Findings[s:e]})
		}
	}
	return out
}

// mergeAndFill correlates LLM-returned verdicts to llmBound findings by
// finding_id. Any missing IDs get a gap-fill: the distinct "unreviewed"
// verdict at confidence 0 (NOT "confirmed" — a model hiccup must not
// read as a real credential, and must not be silently dropped either),
// with a reason string that surfaces the issue. Each gap-fill bumps
// atalaia_llm_missing_verdict_total so prompt/model drift is visible
// operationally.
func mergeAndFill(llmBound []detector.DedupedFinding, llmOut []Verdict) []Verdict {
	byID := make(map[string]Verdict, len(llmOut))
	for _, v := range llmOut {
		byID[v.FindingID] = v
	}

	out := make([]Verdict, 0, len(llmBound))
	for _, d := range llmBound {
		if v, ok := byID[d.ID]; ok {
			// Defensive: a backend without schema enforcement could
			// hand back an unknown verdict string. Treat that as a
			// gap rather than smuggling it through.
			if v.Verdict == VerdictConfirmed || v.Verdict == VerdictDismissed {
				out = append(out, v)
				continue
			}
		}
		metrics.LLMMissingVerdictTotal.Inc()
		out = append(out, Verdict{
			FindingID:  d.ID,
			Verdict:    VerdictUnreviewed,
			Confidence: 0,
			Reason:     "model returned no verdict for this finding",
		})
	}
	return out
}
