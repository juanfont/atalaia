package llm

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/juanfont/atalaia/internal/metrics"
)

// ErrQueueFull is returned by Semaphore.Acquire and AcquireLow when the
// total depth (running + waiting) is at or above queue_max. The API
// handler maps this to HTTP 503.
var ErrQueueFull = errors.New("llm queue full")

type semWaiter struct {
	ch      chan struct{}
	granted bool
}

// Semaphore bounds concurrent LLM calls with two queued priority levels
// plus a non-queuing best-effort path:
//
//   - Acquire (high priority): /check adjudication. Always served before
//     low-priority waiters when a slot opens.
//   - AcquireLow (low priority): /scan/tree adjudication. Waits behind
//     any queued /check caller so tree scans never starve pushes.
//   - TryAcquire (best effort): deep read. Never queues; takes a slot
//     only while no Acquire or AcquireLow caller is waiting.
//
// Size N is set by llm.max_inflight. queueMax caps total depth
// (running + waiting) per llm.queue_max.
type Semaphore struct {
	mu          sync.Mutex
	maxInflight int
	queueMax    int
	inflight    int
	highWaiters []*semWaiter
	lowWaiters  []*semWaiter
	tryNotify   chan struct{}
}

func NewSemaphore(maxInflight, queueMax int) *Semaphore {
	if maxInflight < 1 {
		maxInflight = 1
	}
	return &Semaphore{
		maxInflight: maxInflight,
		queueMax:    queueMax,
	}
}

// Acquire reserves one slot at high priority (/check). If the queue is
// already full, it returns ErrQueueFull without waiting.
func (s *Semaphore) Acquire(ctx context.Context) error {
	return s.acquire(ctx, false)
}

// AcquireLow reserves one slot at low priority (/scan/tree). Queued
// Acquire callers are always served ahead of AcquireLow callers.
func (s *Semaphore) AcquireLow(ctx context.Context) error {
	return s.acquire(ctx, true)
}

func (s *Semaphore) acquire(ctx context.Context, low bool) error {
	s.mu.Lock()
	depth := s.inflight + len(s.highWaiters) + len(s.lowWaiters)
	if s.queueMax > 0 && depth >= s.queueMax {
		s.mu.Unlock()
		return ErrQueueFull
	}
	if s.inflight < s.maxInflight && (!low || len(s.highWaiters) == 0) {
		s.inflight++
		metrics.LLMQueueDepth.Inc()
		metrics.LLMInflight.Inc()
		s.mu.Unlock()
		return nil
	}

	w := &semWaiter{ch: make(chan struct{})}
	if low {
		s.lowWaiters = append(s.lowWaiters, w)
	} else {
		s.highWaiters = append(s.highWaiters, w)
	}
	metrics.LLMQueueDepth.Inc()
	s.notifyTryWaitersLocked()
	s.mu.Unlock()

	select {
	case <-w.ch:
		return nil
	case <-ctx.Done():
		s.mu.Lock()
		if w.granted {
			// A Release handed us the slot while ctx was cancelling;
			// pass it along immediately so it is never leaked.
			s.releaseLocked()
			s.mu.Unlock()
			return ctx.Err()
		}
		if low {
			s.lowWaiters = removeWaiter(s.lowWaiters, w)
		} else {
			s.highWaiters = removeWaiter(s.highWaiters, w)
		}
		metrics.LLMQueueDepth.Dec()
		s.mu.Unlock()
		return ctx.Err()
	}
}

// TryAcquire takes a slot only if one is free, waiting at most wait for
// one to open, and never while any Acquire or AcquireLow caller is
// queued. It is the deep read's admission path.
func (s *Semaphore) TryAcquire(ctx context.Context, wait time.Duration) bool {
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()

	for {
		s.mu.Lock()
		if len(s.highWaiters) > 0 || len(s.lowWaiters) > 0 {
			s.mu.Unlock()
			return false
		}
		if s.inflight < s.maxInflight {
			s.inflight++
			metrics.LLMQueueDepth.Inc()
			metrics.LLMInflight.Inc()
			s.mu.Unlock()
			return true
		}
		if wait <= 0 {
			s.mu.Unlock()
			return false
		}
		if s.tryNotify == nil {
			s.tryNotify = make(chan struct{})
		}
		ch := s.tryNotify
		s.mu.Unlock()

		if timer == nil {
			timer = time.NewTimer(wait)
		}
		select {
		case <-ch:
		case <-timer.C:
			return false
		case <-ctx.Done():
			return false
		}
	}
}

func (s *Semaphore) Release() {
	s.mu.Lock()
	s.releaseLocked()
	s.mu.Unlock()
}

func (s *Semaphore) releaseLocked() {
	s.inflight--
	metrics.LLMInflight.Dec()
	metrics.LLMQueueDepth.Dec()

	var next *semWaiter
	switch {
	case len(s.highWaiters) > 0:
		next = s.highWaiters[0]
		s.highWaiters = s.highWaiters[1:]
	case len(s.lowWaiters) > 0:
		next = s.lowWaiters[0]
		s.lowWaiters = s.lowWaiters[1:]
	}
	if next != nil {
		s.inflight++
		next.granted = true
		metrics.LLMInflight.Inc()
		close(next.ch)
		return
	}
	s.notifyTryWaitersLocked()
}

func (s *Semaphore) notifyTryWaitersLocked() {
	if s.tryNotify != nil {
		close(s.tryNotify)
		s.tryNotify = nil
	}
}

func removeWaiter(ws []*semWaiter, target *semWaiter) []*semWaiter {
	for i, w := range ws {
		if w == target {
			copy(ws[i:], ws[i+1:])
			ws[len(ws)-1] = nil
			return ws[:len(ws)-1]
		}
	}
	return ws
}

// QueueDepth returns the current total depth (running + waiting).
func (s *Semaphore) QueueDepth() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return int64(s.inflight + len(s.highWaiters) + len(s.lowWaiters))
}

// Inflight returns the number of currently running calls.
func (s *Semaphore) Inflight() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inflight
}
