package llm

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/atalaia/internal/detector"
)

func waitIdleWaiting(t *testing.T, s *Semaphore, want int) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for s.idleWaitingCount() < want && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if s.idleWaitingCount() < want {
		t.Fatalf("idle waiters = %d, want %d", s.idleWaitingCount(), want)
	}
}

func TestAcquireIdle_YieldsToQueuedHighAndLow(t *testing.T) {
	s := NewSemaphore(1, 16)
	if err := s.Acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	var (
		mu    sync.Mutex
		order []string
		wg    sync.WaitGroup
	)
	run := func(tag string, acq func(context.Context) error) {
		defer wg.Done()
		if err := acq(context.Background()); err != nil {
			t.Errorf("%s: %v", tag, err)
			return
		}
		mu.Lock()
		order = append(order, tag)
		mu.Unlock()
		s.Release()
	}
	wg.Add(3)
	go run("idle", s.AcquireIdle)
	waitIdleWaiting(t, s, 1)
	go run("low", s.AcquireLow)
	waitForDepth(t, s, 2)
	go run("high", s.Acquire)
	waitForDepth(t, s, 3)
	s.Release()
	wg.Wait()
	if got := strings.Join(order, ","); got != "high,low,idle" {
		t.Fatalf("order = %s, want high,low,idle", got)
	}
}

func TestAcquireIdle_NotCountedInQueueMax(t *testing.T) {
	s := NewSemaphore(1, 2)
	if err := s.Acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = s.AcquireIdle(ctx) }()
	waitIdleWaiting(t, s, 1)
	done := make(chan error, 1)
	go func() { done <- s.Acquire(context.Background()) }()
	waitForDepth(t, s, 2)
	s.Release()
	if err := <-done; err != nil {
		t.Fatalf("Acquire behind an idle waiter: %v", err)
	}
	s.Release()
}

func TestAcquireIdle_Cancel(t *testing.T) {
	s := NewSemaphore(1, 4)
	_ = s.Acquire(context.Background())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.AcquireIdle(ctx) }()
	waitIdleWaiting(t, s, 1)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	s.Release()
	if s.Inflight() != 0 {
		t.Fatalf("inflight = %d after release", s.Inflight())
	}
}

// echoVerdicts confirms every finding ID listed in the user prompt.
func echoVerdicts(req ChatRequest) ChatResponse {
	user := req.Messages[len(req.Messages)-1].Content
	ids := strings.Split(strings.TrimSuffix(strings.TrimPrefix(user, "findings:"), ";"), ";")
	var vs []rawVerdict
	for _, id := range ids {
		if id != "" {
			vs = append(vs, rawVerdict{FindingID: id, Verdict: VerdictConfirmed, Confidence: 0.9, Reason: "real"})
		}
	}
	b, _ := json.Marshal(map[string]any{"verdicts": vs})
	var resp ChatResponse
	resp.Choices = append(resp.Choices, struct {
		Message      Message `json:"message"`
		FinishReason string  `json:"finish_reason"`
	}{Message: Message{Role: "assistant", Content: string(b)}, FinishReason: "stop"})
	return resp
}

const sweepDiff = `diff --git a/a.txt b/a.txt
--- /dev/null
+++ b/a.txt
@@ -0,0 +1,1 @@
+tok=zq81rmw7xkkd
diff --git a/b.txt b/b.txt
--- /dev/null
+++ b/b.txt
@@ -0,0 +1,1 @@
+tok=vv93lpqe2nzj
`

func sweepFindings() []detector.DedupedFinding {
	return []detector.DedupedFinding{
		{ID: "f1", File: "a.txt", Line: 1, Match: "zq81rmw7xkkd", Detections: []detector.Detection{{DetectorName: "x"}}},
		{ID: "f2", File: "b.txt", Line: 1, Match: "vv93lpqe2nzj", Detections: []detector.Detection{{DetectorName: "x"}}},
	}
}

func TestAdjudicateSweep_OneSlotPerCall(t *testing.T) {
	var (
		mu    sync.Mutex
		order []string
	)
	var a *Adjudicator
	calls := 0
	fc := &fakeClient{respond: func(req ChatRequest) (ChatResponse, error) {
		calls++
		mu.Lock()
		order = append(order, "sweep")
		mu.Unlock()
		if calls == 1 {
			go func() {
				_ = a.sem.Acquire(context.Background())
				mu.Lock()
				order = append(order, "check")
				mu.Unlock()
				a.sem.Release()
			}()
			waitForDepth(t, a.sem, 2)
		}
		return echoVerdicts(req), nil
	}}
	a = newAdjudicator(t, fc)
	res, unreviewed, err := a.AdjudicateSweep(context.Background(), []byte(sweepDiff), sweepFindings(), SweepOptions{MaxPromptTokens: onePerCall, Retries: 2, Backoff: time.Millisecond})
	if err != nil || len(unreviewed) != 0 {
		t.Fatalf("err=%v unreviewed=%v", err, unreviewed)
	}
	if got := strings.Join(order, ","); got != "sweep,check,sweep" {
		t.Fatalf("order = %s, want the queued check between the two sweep calls", got)
	}
	if len(res.Verdicts) != 2 || res.LLMCalls != 2 {
		t.Fatalf("verdicts=%d calls=%d", len(res.Verdicts), res.LLMCalls)
	}
}

func TestAdjudicateSweep_PromptCapSplitsCalls(t *testing.T) {
	fc := &fakeClient{respond: func(req ChatRequest) (ChatResponse, error) { return echoVerdicts(req), nil }}
	a := newAdjudicator(t, fc)
	a.cfg.ContextBudget.InputTokens = 100000
	if _, _, err := a.AdjudicateSweep(context.Background(), []byte(sweepDiff), sweepFindings(), SweepOptions{MaxPromptTokens: 100000}); err != nil {
		t.Fatal(err)
	}
	wide := fc.calls
	fc.calls = 0
	if _, _, err := a.AdjudicateSweep(context.Background(), []byte(sweepDiff), sweepFindings(), SweepOptions{MaxPromptTokens: onePerCall}); err != nil {
		t.Fatal(err)
	}
	if wide != 1 || fc.calls != 2 {
		t.Fatalf("calls: wide budget %d (want 1), capped %d (want 2)", wide, fc.calls)
	}
}

func TestAdjudicateSweep_RetryThenUnreviewed(t *testing.T) {
	fc := &fakeClient{respond: func(req ChatRequest) (ChatResponse, error) {
		if strings.Contains(req.Messages[len(req.Messages)-1].Content, "f1") {
			return ChatResponse{}, errors.New("upstream 500")
		}
		return echoVerdicts(req), nil
	}}
	a := newAdjudicator(t, fc)
	res, unreviewed, err := a.AdjudicateSweep(context.Background(), []byte(sweepDiff), sweepFindings(), SweepOptions{MaxPromptTokens: onePerCall, Retries: 2, Backoff: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(unreviewed, ",") != "f1" {
		t.Fatalf("unreviewed = %v, want [f1]", unreviewed)
	}
	if len(res.Verdicts) != 1 || res.Verdicts[0].FindingID != "f2" {
		t.Fatalf("verdicts = %+v", res.Verdicts)
	}
	if fc.calls != 4 {
		t.Fatalf("calls = %d, want 3 for f1 (1 + 2 retries) and 1 for f2", fc.calls)
	}
}

// onePerCall fits one sweepFindings entry per call but not two: the
// test adjudicator reserves 256 output tokens, and each finding body is
// about 20 tokens.
const onePerCall = 256 + 40
