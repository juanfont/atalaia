package sweeps

import (
	"time"

	"github.com/juanfont/atalaia/internal/audit"
	"github.com/juanfont/atalaia/internal/llm"
	"github.com/juanfont/atalaia/internal/redact"
)

// AuditEntry is the audit record of one finished sweep, redacted like
// /check's unless reveal (observability.audit.reveal_matches) is set.
func AuditEntry(v JobView, reveal bool, model string) audit.Entry {
	e := audit.Entry{
		Timestamp:    time.Now().UTC().Format(time.RFC3339Nano),
		RequestID:    "sweep-" + v.ID,
		Client:       v.Client,
		BundleBytes:  v.BundleBytes,
		Commits:      v.Stats.CommitsWalked,
		AfterDedup:   v.Stats.Findings,
		LLMInvoked:   v.Stats.LLMCalls > 0,
		LLMCalls:     v.Stats.LLMCalls,
		LLMModel:     model,
		LLMLatencyMs: v.Stats.LLMTime.Milliseconds(),
		Truncated:    v.Stats.Truncated,
		Verdicts:     make([]audit.Verdict, 0, len(v.Results)),
	}
	for _, f := range v.Results {
		switch f.Verdict {
		case llm.VerdictConfirmed:
			e.Confirmed++
		case llm.VerdictDismissed:
			e.Dismissed++
		}
		av := audit.Verdict{
			ID:           f.ID,
			File:         f.Value.Introduced.File,
			Line:         f.Value.Introduced.Line,
			MatchPreview: redact.Preview(f.Value.Match),
			Verdict:      f.Verdict,
			Confidence:   f.Confidence,
			Reason:       redact.Scrub(f.Reason, f.Value.Match),
			Commit:       f.Value.Introduced.Commit.Hash.String(),
		}
		if reveal {
			av.Match = f.Value.Match
		}
		e.Verdicts = append(e.Verdicts, av)
	}
	return e
}
