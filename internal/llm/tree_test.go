package llm

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/atalaia/internal/detector"
	"github.com/juanfont/atalaia/internal/types"
)

func TestSemaphore_HighPriorityJumpsAheadOfLowPriority(t *testing.T) {
	s := NewSemaphore(1, 16)
	if err := s.Acquire(context.Background()); err != nil {
		t.Fatalf("initial Acquire: %v", err)
	}

	var (
		mu    sync.Mutex
		order []string
	)
	record := func(tag string) {
		mu.Lock()
		order = append(order, tag)
		mu.Unlock()
	}

	lowDone := make(chan struct{})
	highDone := make(chan struct{})

	// Queue a low-priority (/scan/tree) caller first.
	go func() {
		if err := s.AcquireLow(context.Background()); err != nil {
			t.Errorf("AcquireLow: %v", err)
			return
		}
		record("low")
		s.Release()
		close(lowDone)
	}()
	waitForDepth(t, s, 2)

	// Queue a high-priority (/check) caller second.
	go func() {
		if err := s.Acquire(context.Background()); err != nil {
			t.Errorf("Acquire high: %v", err)
			return
		}
		record("high")
		s.Release()
		close(highDone)
	}()
	waitForDepth(t, s, 3)

	// Release the initial slot: high must run before low.
	s.Release()
	<-highDone
	<-lowDone

	if len(order) != 2 || order[0] != "high" || order[1] != "low" {
		t.Fatalf("wakeup order = %v, want [high low]", order)
	}
	if s.Inflight() != 0 || s.QueueDepth() != 0 {
		t.Errorf("final state inflight=%d depth=%d, want 0/0", s.Inflight(), s.QueueDepth())
	}
}

func TestSemaphore_TryAcquireYieldsToLowWaiters(t *testing.T) {
	s := NewSemaphore(1, 16)
	if err := s.Acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		_ = s.AcquireLow(context.Background())
		s.Release()
		close(done)
	}()
	waitForDepth(t, s, 2)

	start := time.Now()
	if s.TryAcquire(context.Background(), 500*time.Millisecond) {
		t.Fatal("TryAcquire must not take a slot while a low-priority waiter is queued")
	}
	if time.Since(start) > 50*time.Millisecond {
		t.Errorf("TryAcquire blocked for %v instead of yielding immediately", time.Since(start))
	}
	s.Release()
	<-done
}

func waitForDepth(t *testing.T, s *Semaphore, want int64) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for s.QueueDepth() < want && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if s.QueueDepth() < want {
		t.Fatalf("QueueDepth=%d, want >= %d", s.QueueDepth(), want)
	}
}

func TestAdjudicateTree_FileContextAndShortCircuits(t *testing.T) {
	var capturedUserPrompt string
	client := &fakeClient{
		respond: func(req ChatRequest) (ChatResponse, error) {
			if len(req.Messages) > 1 {
				capturedUserPrompt = req.Messages[1].Content
			}
			return ChatResponse{
				Choices: []struct {
					Message      Message `json:"message"`
					FinishReason string  `json:"finish_reason"`
				}{{
					FinishReason: "stop",
					Message: Message{
						Content: `{"verdicts":[{"finding_id":"live1","verdict":"confirmed","confidence":0.9,"reason":"real key"}]}`,
					},
				}},
			}, nil
		},
	}

	cfg := types.LLMConfig{
		Model:                 "test-model",
		MaxInflight:           1,
		QueueMax:              4,
		MaxFindingsPerRequest: 20,
		MaxFindingsPerCall:    10,
		Profile:               "gemma4",
		ContextBudget: types.ContextBudgetConfig{
			InputTokens:         8000,
			OutputTokens:        1000,
			FindingContextLines: 2,
		},
		Profiles: map[string]types.LLMProfile{
			"gemma4": {
				SystemTemplate: "../../prompts/gemma4_system.tmpl",
				UserTemplate:   "../../prompts/gemma4_user.tmpl",
			},
		},
	}
	adj, err := NewAdjudicator(cfg, client)
	if err != nil {
		t.Fatalf("NewAdjudicator: %v", err)
	}

	files := []detector.TreeFile{
		{
			Path:    "deploy/java.sh",
			Content: []byte("#!/bin/sh\nkeytool -keystore $JAVA_HOME/lib/security/cacerts -storepass changeit\n"),
		},
		{
			Path:    "deploy/minio.yaml",
			Content: []byte("minio:\n  root_user: root-user\n  root_password: super-secret-value\n"),
		},
		{
			Path:    "app/config.py",
			Content: []byte("# line 1\n# line 2\nAPI_KEY = 'live-secret-token-value'\n# line 4\n# line 5\n"),
		},
	}
	deduped := []detector.DedupedFinding{
		{
			ID: "jdk1", File: "deploy/java.sh", Line: 2, Match: "changeit",
			Detections: []detector.Detection{{DetectorType: "gitleaks", Rule: "generic-api-key"}},
		},
		{
			ID: "pair1", File: "deploy/minio.yaml", Line: 2, Match: "root-user",
			Detections: []detector.Detection{{DetectorType: "gitleaks", Rule: "generic-api-key"}},
		},
		{
			ID: "live1", File: "app/config.py", Line: 3, Match: "live-secret-token-value",
			Detections: []detector.Detection{{DetectorType: "gitleaks", Rule: "generic-api-key"}},
		},
	}

	res, err := adj.AdjudicateTree(context.Background(), files, deduped)
	if err != nil {
		t.Fatalf("AdjudicateTree: %v", err)
	}
	if !res.LLMInvoked || res.LLMCalls != 1 {
		t.Errorf("LLMInvoked=%v LLMCalls=%d, want true/1", res.LLMInvoked, res.LLMCalls)
	}
	if len(res.Verdicts) != 3 {
		t.Fatalf("got %d verdicts, want 3", len(res.Verdicts))
	}
	byID := map[string]Verdict{}
	for _, v := range res.Verdicts {
		byID[v.FindingID] = v
	}
	if byID["jdk1"].Verdict != VerdictDismissed {
		t.Errorf("jdk1 = %+v, want dismissed via truststore short-circuit", byID["jdk1"])
	}
	if byID["pair1"].Verdict != VerdictDismissed {
		t.Errorf("pair1 = %+v, want dismissed via paired access-key short-circuit", byID["pair1"])
	}
	if byID["live1"].Verdict != VerdictConfirmed {
		t.Errorf("live1 = %+v, want confirmed", byID["live1"])
	}
	if !strings.Contains(capturedUserPrompt, "# line 2") || !strings.Contains(capturedUserPrompt, "# line 4") {
		t.Errorf("expected file context lines around line 3 in prompt, got:\n%s", capturedUserPrompt)
	}
}
