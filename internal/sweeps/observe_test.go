package sweeps

import (
	"strings"
	"testing"
	"time"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/juanfont/atalaia/internal/history"
	"github.com/juanfont/atalaia/internal/llm"
)

func doneView() JobView {
	v := &Value{Match: "pw-very-secret-1", Introduced: Located{
		Commit: history.Commit{Hash: plumbing.NewHash(strings.Repeat("ab", 20)), When: time.Unix(0, 0)}, File: "cfg.env", Line: 3}}
	return JobView{ID: "j1", Client: "portal", Status: StatusDone, BundleBytes: 1234,
		Results: []Finding{{Value: v, ID: "f1", Verdict: llm.VerdictConfirmed, Confidence: 0.9, Reason: "real: pw-very-secret-1"}},
		Stats:   Stats{DetectStats: DetectStats{CommitsWalked: 7}, Findings: 1, Reviewed: 1, LLMCalls: 2}}
}

func TestAuditEntry_RedactsUnlessRevealed(t *testing.T) {
	e := AuditEntry(doneView(), false, "m")
	if e.RequestID != "sweep-j1" || e.Client != "portal" || e.BundleBytes != 1234 || e.Commits != 7 || e.Confirmed != 1 {
		t.Fatalf("entry = %+v", e)
	}
	if len(e.Verdicts) != 1 || e.Verdicts[0].Match != "" || e.Verdicts[0].Commit != strings.Repeat("ab", 20) {
		t.Fatalf("verdicts = %+v", e.Verdicts)
	}
	if strings.Contains(e.Verdicts[0].Reason, "pw-very-secret-1") || strings.Contains(e.Verdicts[0].MatchPreview, "pw-very-secret-1") {
		t.Fatalf("raw value in audit: %+v", e.Verdicts[0])
	}
	if AuditEntry(doneView(), true, "m").Verdicts[0].Match != "pw-very-secret-1" {
		t.Fatal("reveal_matches did not reveal")
	}
}
