package sweeps

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/atalaia/internal/history"
	"github.com/juanfont/atalaia/internal/types"
)

func bundleBytes(t *testing.T) []byte {
	t.Helper()
	dir := buildRepo(t, []step{{Files: map[string]string{"a.txt": "x\n"}}})
	p := filepath.Join(t.TempDir(), "r.bundle")
	git(t, dir, "bundle", "create", "-q", p, "--all")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *clock) Add(d time.Duration) { c.mu.Lock(); c.now = c.now.Add(d); c.mu.Unlock() }
func newClock() *clock               { return &clock{now: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)} }
func testCfg(dir string) types.SweepsConfig {
	return types.SweepsConfig{Enabled: true, Dir: dir, MaxBundleBytes: 1 << 20, MaxObjectBytes: 1 << 20, MinFreeBytes: 0,
		MaxRunning: 1, QueueMax: 2, MaxRuntime: time.Hour, LLMOutageMax: 30 * time.Minute,
		ResultGrace: 10 * time.Minute, ResultTTL: 24 * time.Hour}
}

// gate is a RunFunc that blocks until released, then returns result.
type gate struct {
	release chan struct{}
	started chan string
	err     error
}

func newGate() *gate { return &gate{release: make(chan struct{}), started: make(chan string, 8)} }

func (g *gate) run(ctx context.Context, repo *history.Repo, p Progress) ([]Finding, Stats, error) {
	g.started <- repo.Tips[0].String()
	select {
	case <-g.release:
	case <-ctx.Done():
		return nil, Stats{}, ctx.Err()
	}
	if p != nil {
		p(1, 1, 0)
	}
	return nil, Stats{}, g.err
}

func newManager(t *testing.T, g *gate, c *clock, ready func() bool) (*Manager, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "sweeps")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if ready == nil {
		ready = func() bool { return true }
	}
	m := NewManager(testCfg(dir), g.run, ManagerOptions{Now: c.Now, Ready: ready})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); m.Wait() })
	m.Start(ctx)
	return m, dir
}

func waitStatus(t *testing.T, m *Manager, client, id string, want Status) JobView {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if v, ok := m.Get(client, id); ok && v.Status == want {
			return v
		}
		time.Sleep(5 * time.Millisecond)
	}
	v, _ := m.Get(client, id)
	t.Fatalf("status = %q, want %q", v.Status, want)
	return v
}

func waitEmpty(t *testing.T, dir string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if e, _ := os.ReadDir(dir); len(e) == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	e, _ := os.ReadDir(dir)
	t.Fatalf("sweep dir not empty: %v", e)
}

func TestSubmit_TooLarge(t *testing.T) {
	m, dir := newManager(t, newGate(), newClock(), nil)
	big := append(bundleBytes(t), bytes.Repeat([]byte{0}, 2<<20)...)
	if _, err := m.Submit("portal", bytes.NewReader(big)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v", err)
	}
	waitEmpty(t, dir)
}

func TestSubmit_NotBundle(t *testing.T) {
	m, dir := newManager(t, newGate(), newClock(), nil)
	if _, err := m.Submit("portal", strings.NewReader("hello")); !errors.Is(err, history.ErrNotBundle) {
		t.Fatalf("err = %v", err)
	}
	waitEmpty(t, dir)
}

func TestSubmit_PartialBundle(t *testing.T) {
	m, _ := newManager(t, newGate(), newClock(), nil)
	in := "# v2 git bundle\n-" + strings.Repeat("a", 40) + " x\n" + strings.Repeat("b", 40) + " refs/heads/main\n\nPACK"
	if _, err := m.Submit("portal", strings.NewReader(in)); !errors.Is(err, history.ErrPartialBundle) {
		t.Fatalf("err = %v", err)
	}
}

func TestSubmit_QueueFull(t *testing.T) {
	g := newGate()
	m, _ := newManager(t, g, newClock(), nil)
	b := bundleBytes(t)
	v, err := m.Submit("portal", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	<-g.started
	waitStatus(t, m, "portal", v.ID, StatusRunning)
	for i := 0; i < 2; i++ {
		if _, err := m.Submit("portal", bytes.NewReader(b)); err != nil {
			t.Fatalf("queued submit %d: %v", i, err)
		}
	}
	if _, err := m.Submit("portal", bytes.NewReader(b)); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("err = %v, want ErrQueueFull", err)
	}
	close(g.release)
}

func TestJob_DirRemovedOnEveryOutcome(t *testing.T) {
	c := newClock()
	for _, outcome := range []string{"done", "failed", "canceled"} {
		t.Run(outcome, func(t *testing.T) {
			g := newGate()
			if outcome == "failed" {
				g.err = errors.New("boom")
			}
			m, dir := newManager(t, g, c, nil)
			v, err := m.Submit("portal", bytes.NewReader(bundleBytes(t)))
			if err != nil {
				t.Fatal(err)
			}
			<-g.started
			switch outcome {
			case "canceled":
				if !m.Delete("portal", v.ID) {
					t.Fatal("delete failed")
				}
			default:
				close(g.release)
				want := StatusDone
				if outcome == "failed" {
					want = StatusFailed
				}
				waitStatus(t, m, "portal", v.ID, want)
			}
			waitEmpty(t, dir)
		})
	}
}

func TestGet_OtherClientNotFound(t *testing.T) {
	g := newGate()
	m, _ := newManager(t, g, newClock(), nil)
	v, err := m.Submit("portal", bytes.NewReader(bundleBytes(t)))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Get("other", v.ID); ok {
		t.Fatal("another client sees the job")
	}
	if m.Delete("other", v.ID) {
		t.Fatal("another client deleted the job")
	}
	close(g.release)
}

func TestReaper_GraceAndTTL(t *testing.T) {
	c := newClock()
	g := newGate()
	close(g.release)
	m, _ := newManager(t, g, c, nil)
	b := bundleBytes(t)
	fetched, _ := m.Submit("portal", bytes.NewReader(b))
	waitStatus(t, m, "portal", fetched.ID, StatusDone) // first fetch starts grace
	unfetched, _ := m.Submit("portal", bytes.NewReader(b))
	deadline := time.Now().Add(5 * time.Second)
	for !m.finished(unfetched.ID) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	c.Add(11 * time.Minute)
	m.reap()
	if _, ok := m.Get("portal", fetched.ID); ok {
		t.Fatal("fetched job kept past result_grace")
	}
	if !m.exists(unfetched.ID) {
		t.Fatal("unfetched job dropped before result_ttl")
	}
	c.Add(24 * time.Hour)
	m.reap()
	if m.exists(unfetched.ID) {
		t.Fatal("unfetched job kept past result_ttl")
	}
}

func TestReaper_MaxRuntime(t *testing.T) {
	c := newClock()
	g := newGate()
	m, dir := newManager(t, g, c, nil)
	v, _ := m.Submit("portal", bytes.NewReader(bundleBytes(t)))
	<-g.started
	c.Add(61 * time.Minute)
	m.reap()
	got := waitStatus(t, m, "portal", v.ID, StatusFailed)
	if !strings.Contains(got.Err, "max_runtime") {
		t.Fatalf("err = %q", got.Err)
	}
	waitEmpty(t, dir)
}

func TestReaper_LLMOutage(t *testing.T) {
	c := newClock()
	g := newGate()
	var mu sync.Mutex
	up := true
	m, _ := newManager(t, g, c, func() bool { mu.Lock(); defer mu.Unlock(); return up })
	v, _ := m.Submit("portal", bytes.NewReader(bundleBytes(t)))
	<-g.started
	mu.Lock()
	up = false
	mu.Unlock()
	m.reap()
	c.Add(20 * time.Minute)
	m.reap()
	if got, _ := m.Get("portal", v.ID); got.Status != StatusRunning {
		t.Fatalf("failed after 20m of outage: %+v", got)
	}
	c.Add(11 * time.Minute)
	m.reap()
	got := waitStatus(t, m, "portal", v.ID, StatusFailed)
	if !strings.Contains(got.Err, "unreachable") {
		t.Fatalf("err = %q", got.Err)
	}
}

func TestRunning_RespectsMaxRunning(t *testing.T) {
	g := newGate()
	m, _ := newManager(t, g, newClock(), nil)
	b := bundleBytes(t)
	first, _ := m.Submit("portal", bytes.NewReader(b))
	second, _ := m.Submit("portal", bytes.NewReader(b))
	<-g.started
	time.Sleep(50 * time.Millisecond)
	if v, _ := m.Get("portal", second.ID); v.Status != StatusQueued {
		t.Fatalf("second = %q while first runs", v.Status)
	}
	g.release <- struct{}{}
	waitStatus(t, m, "portal", first.ID, StatusDone)
	<-g.started
	close(g.release)
	waitStatus(t, m, "portal", second.ID, StatusDone)
}

func TestWait_RemovesJobDataBeforeReturning(t *testing.T) {
	g := newGate()
	dir := filepath.Join(t.TempDir(), "sweeps")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	m := NewManager(testCfg(dir), g.run, ManagerOptions{Now: newClock().Now})
	ctx, cancel := context.WithCancel(context.Background())
	m.Start(ctx)
	if _, err := m.Submit("portal", bytes.NewReader(bundleBytes(t))); err != nil {
		t.Fatal(err)
	}
	<-g.started
	cancel()
	m.Wait()
	if e, _ := os.ReadDir(dir); len(e) != 0 {
		t.Fatalf("job data left after Wait: %v", e)
	}
}

func TestSubmit_ConcurrentUploadsCountAgainstQueue(t *testing.T) {
	g := newGate()
	m, _ := newManager(t, g, newClock(), nil)
	b := bundleBytes(t)
	first, err := m.Submit("portal", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	<-g.started
	waitStatus(t, m, "portal", first.ID, StatusRunning)
	// Two uploads still streaming take both queue slots.
	type res struct{ err error }
	var writers []*io.PipeWriter
	results := make(chan res, 2)
	for i := 0; i < 2; i++ {
		pr, pw := io.Pipe()
		writers = append(writers, pw)
		go func() { _, err := m.Submit("portal", pr); results <- res{err} }()
	}
	deadline := time.Now().Add(2 * time.Second)
	for m.uploadingCount() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if _, err := m.Submit("portal", bytes.NewReader(b)); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("third upload: err = %v, want ErrQueueFull while two stream", err)
	}
	for _, w := range writers {
		_, _ = w.Write(b)
		_ = w.Close()
	}
	for i := 0; i < 2; i++ {
		if r := <-results; r.err != nil {
			t.Fatalf("streaming upload: %v", r.err)
		}
	}
	close(g.release)
}

func TestSubmit_ReservesSpaceForUploadsInFlight(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sweeps")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := testCfg(dir)
	cfg.QueueMax = 5
	// Room for one upload beyond the floor, not two.
	free := 3*cfg.MaxBundleBytes + cfg.MinFreeBytes - 1
	m := NewManager(cfg, newGate().run, ManagerOptions{Now: newClock().Now, FreeBytes: func(string) (int64, error) { return free, nil }})
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() { _, err := m.Submit("portal", pr); done <- err }()
	deadline := time.Now().Add(2 * time.Second)
	for m.uploadingCount() < 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if _, err := m.Submit("portal", bytes.NewReader(bundleBytes(t))); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("err = %v, want ErrNoSpace with one upload in flight", err)
	}
	_ = pw.CloseWithError(errors.New("client went away"))
	<-done
}

func TestJob_OversizedObjectFailsClearly(t *testing.T) {
	g := newGate()
	close(g.release)
	dir := filepath.Join(t.TempDir(), "sweeps")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := testCfg(dir)
	cfg.MaxObjectBytes = 1
	m := NewManager(cfg, g.run, ManagerOptions{Now: newClock().Now})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); m.Wait() })
	m.Start(ctx)
	v, err := m.Submit("portal", bytes.NewReader(bundleBytes(t)))
	if err != nil {
		t.Fatal(err)
	}
	got := waitStatus(t, m, "portal", v.ID, StatusFailed)
	if !strings.Contains(got.Err, "max_object_bytes") {
		t.Fatalf("err = %q", got.Err)
	}
}
