package sweeps

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/juanfont/atalaia/internal/history"
	"github.com/juanfont/atalaia/internal/types"
	"github.com/rs/zerolog/log"
)

var (
	// ErrTooLarge: the upload is over server.sweeps.max_bundle_bytes.
	ErrTooLarge = errors.New("bundle is over server.sweeps.max_bundle_bytes")
	// ErrQueueFull: server.sweeps.queue_max jobs are already waiting.
	ErrQueueFull = errors.New("sweep queue is full")
	// ErrNoSpace: the sweep volume lacks room for another upload.
	ErrNoSpace = errors.New("not enough free space for another sweep")
	// ErrModelUnreachable: the model stayed down past
	// server.sweeps.llm_outage_max while the sweep waited to review.
	ErrModelUnreachable = errors.New("model unreachable for longer than server.sweeps.llm_outage_max")
)

type Status string

const (
	StatusQueued   Status = "queued"
	StatusRunning  Status = "running"
	StatusDone     Status = "done"
	StatusFailed   Status = "failed"
	StatusCanceled Status = "canceled"
)

// RunFunc sweeps one opened repository; Run, with its config bound.
type RunFunc func(ctx context.Context, repo *history.Repo, progress Progress) ([]Finding, Stats, error)

// JobView is a point-in-time copy of a job. Results and Stats are set
// once the job is done.
type JobView struct {
	ID, Client  string
	Status      Status
	Err         string
	Done, Total int
	Findings    int
	BundleBytes int64
	Results     []Finding
	Stats       Stats
}

type job struct {
	id, client  string
	dir         string
	bundleBytes int64
	status      Status
	err         string
	done, total int
	findings    int
	results     []Finding
	stats       Stats
	created     time.Time
	started     time.Time
	finished    time.Time
	fetched     time.Time
	cancel      context.CancelFunc
	failReason  string
	deleted     bool
}

func (j *job) view() JobView {
	return JobView{ID: j.id, Client: j.client, Status: j.status, Err: j.err, Done: j.done, Total: j.total,
		Findings: j.findings, BundleBytes: j.bundleBytes, Results: j.results, Stats: j.stats}
}

type ManagerOptions struct {
	// Now defaults to time.Now.
	Now func() time.Time
	// Ready reports whether the model is reachable; nil means always.
	Ready func() bool
	// OnFinish, when set, is called once per job that ran, with its
	// final view.
	OnFinish func(JobView, time.Duration)
	// FreeBytes defaults to the package's FreeBytes.
	FreeBytes func(dir string) (int64, error)
}

// Manager runs sweep jobs in the background. Jobs live in memory only;
// their repository data lives under the sweep directory only while the
// job runs.
type Manager struct {
	cfg  types.SweepsConfig
	run  RunFunc
	opt  ManagerOptions
	mu   sync.Mutex
	jobs map[string]*job
	// queue holds queued jobs in submission order.
	queue   []*job
	running int
	// uploading counts uploads still streaming: they hold a queue slot
	// and room on the volume before a single byte is written.
	uploading   int
	wake        chan struct{}
	outageSince time.Time
	// workers tracks running jobs, so shutdown can wait for each to
	// delete its repository data.
	workers sync.WaitGroup
	// loop is done when the dispatcher has stopped.
	loop sync.WaitGroup
}

func NewManager(cfg types.SweepsConfig, run RunFunc, opt ManagerOptions) *Manager {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Ready == nil {
		opt.Ready = func() bool { return true }
	}
	if opt.FreeBytes == nil {
		opt.FreeBytes = FreeBytes
	}
	return &Manager{cfg: cfg, run: run, opt: opt, jobs: map[string]*job{}, wake: make(chan struct{}, 1)}
}

// Start runs the dispatcher and the reaper until ctx ends.
func (m *Manager) Start(ctx context.Context) {
	m.loop.Add(1)
	go func() {
		defer m.loop.Done()
		tick := time.NewTicker(time.Minute)
		defer tick.Stop()
		for {
			m.dispatch(ctx)
			select {
			case <-ctx.Done():
				m.cancelAll()
				return
			case <-m.wake:
			case <-tick.C:
				m.reap()
			}
		}
	}()
}

func (m *Manager) poke() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Submit stores the upload in a new job directory and queues the job.
// The queue slot and the room on the volume are reserved before the body
// is read, so concurrent uploads can't overrun either.
func (m *Manager) Submit(client string, body io.Reader) (JobView, error) {
	if err := m.reserve(); err != nil {
		return JobView{}, err
	}
	reserved := true
	defer func() {
		if reserved {
			m.mu.Lock()
			m.uploading--
			m.mu.Unlock()
		}
	}()

	id, err := newID()
	if err != nil {
		return JobView{}, err
	}
	dir := filepath.Join(m.cfg.Dir, id)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return JobView{}, err
	}
	n, err := m.store(dir, body)
	if err != nil {
		_ = os.RemoveAll(dir)
		return JobView{}, err
	}

	j := &job{id: id, client: client, dir: dir, bundleBytes: n, status: StatusQueued, created: m.opt.Now()}
	m.mu.Lock()
	m.uploading--
	reserved = false
	m.jobs[id] = j
	m.queue = append(m.queue, j)
	v := j.view()
	m.mu.Unlock()
	m.poke()
	return v, nil
}

// reserve takes a queue slot and checks the volume has room for this
// upload on top of every upload still streaming and every queued job's
// future index, plus the configured floor.
func (m *Manager) reserve() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.queue)+m.uploading >= m.cfg.QueueMax {
		return ErrQueueFull
	}
	free, err := m.opt.FreeBytes(m.cfg.Dir)
	if err != nil {
		return err
	}
	pending := int64(m.uploading + len(m.queue))
	if free-pending*m.cfg.MaxBundleBytes < 2*m.cfg.MaxBundleBytes+m.cfg.MinFreeBytes {
		return ErrNoSpace
	}
	m.uploading++
	return nil
}

func (m *Manager) uploadingCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.uploading
}

// store writes the bundle under the size cap and checks its header.
func (m *Manager) store(dir string, body io.Reader) (int64, error) {
	p := filepath.Join(dir, "bundle")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(f, io.LimitReader(body, m.cfg.MaxBundleBytes+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return n, err
	}
	if n > m.cfg.MaxBundleBytes {
		return n, ErrTooLarge
	}
	f, err = os.Open(p)
	if err != nil {
		return n, err
	}
	defer f.Close()
	_, err = history.ReadHeader(bufio.NewReader(f))
	return n, err
}

func newID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Get returns the job if client created it. The first Get of a finished
// job starts its result grace period.
func (m *Manager) Get(client, id string) (JobView, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	if !ok || j.client != client || j.deleted {
		return JobView{}, false
	}
	if !j.finished.IsZero() && j.fetched.IsZero() {
		j.fetched = m.opt.Now()
	}
	return j.view(), true
}

// Delete cancels a running job or discards any other. Only the client
// that created it may.
func (m *Manager) Delete(client, id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	if !ok || j.client != client || j.deleted {
		return false
	}
	switch j.status {
	case StatusQueued:
		m.removeQueuedLocked(j)
		delete(m.jobs, id)
		_ = os.RemoveAll(j.dir)
	case StatusRunning:
		j.deleted = true
		j.cancel()
	default:
		delete(m.jobs, id)
	}
	return true
}

func (m *Manager) removeQueuedLocked(j *job) {
	for i, q := range m.queue {
		if q == j {
			m.queue = append(m.queue[:i], m.queue[i+1:]...)
			return
		}
	}
}

func (m *Manager) dispatch(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for m.running < m.cfg.MaxRunning && len(m.queue) > 0 && ctx.Err() == nil {
		j := m.queue[0]
		m.queue = m.queue[1:]
		jctx, cancel := context.WithCancel(ctx)
		j.cancel = cancel
		j.status = StatusRunning
		j.started = m.opt.Now()
		m.running++
		m.workers.Add(1)
		go m.work(jctx, j)
	}
}

func (m *Manager) work(ctx context.Context, j *job) {
	defer m.workers.Done()
	start := time.Now()
	results, stats, err := m.execute(ctx, j)
	_ = os.RemoveAll(j.dir)

	m.mu.Lock()
	j.cancel()
	m.running--
	j.finished = m.opt.Now()
	switch {
	case j.failReason != "":
		j.status, j.err = StatusFailed, j.failReason
	case j.deleted:
		j.status = StatusCanceled
	case err != nil:
		j.status, j.err = StatusFailed, publicError(err)
	default:
		j.status, j.results, j.stats = StatusDone, results, stats
	}
	if j.status != StatusDone {
		j.stats = stats
	}
	if j.deleted {
		delete(m.jobs, j.id)
	}
	v := j.view()
	m.mu.Unlock()

	ev := log.Info()
	if err != nil && j.status == StatusFailed {
		ev = log.Warn().AnErr("cause", err)
	}
	ev.Str("sweep_id", v.ID).Str("client", v.Client).Str("status", string(v.Status)).
		Int64("bundle_bytes", v.BundleBytes).Int("commits", stats.CommitsWalked).
		Int("findings", stats.Findings).Int("reviewed", stats.Reviewed).Int("unreviewed", stats.Unreviewed).
		Int("unscanned_commits", len(stats.Unscanned)).Dur("took", time.Since(start)).Msg("sweep finished")
	if m.opt.OnFinish != nil {
		m.opt.OnFinish(v, time.Since(start))
	}
	m.poke()
}

func (m *Manager) execute(ctx context.Context, j *job) ([]Finding, Stats, error) {
	log.Info().Str("sweep_id", j.id).Str("client", j.client).Int64("bundle_bytes", j.bundleBytes).Msg("sweep started")
	objects := filepath.Join(j.dir, "objects")
	if err := os.Mkdir(objects, 0o700); err != nil {
		return nil, Stats{}, err
	}
	bundle := filepath.Join(j.dir, "bundle")
	repo, err := history.OpenLimited(bundle, objects, m.cfg.MaxObjectBytes)
	_ = os.Remove(bundle)
	if err != nil {
		return nil, Stats{}, err
	}
	return m.run(ctx, repo, func(done, total, findings int) {
		m.mu.Lock()
		j.done, j.total, j.findings = done, total, findings
		m.mu.Unlock()
	})
}

// publicError keeps error text the caller can act on and hides the rest,
// which may quote repository content, behind a pointer to the log.
func publicError(err error) string {
	for _, known := range []error{history.ErrTooManyCommits, history.ErrNoCommits, history.ErrNotBundle, history.ErrPartialBundle, history.ErrObjectTooLarge, ErrModelUnreachable} {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	return "sweep failed; the server log has details"
}

// reap drops expired results and fails jobs over max_runtime or waiting
// out a model outage longer than llm_outage_max.
func (m *Manager) reap() {
	now := m.opt.Now()
	ready := m.opt.Ready()
	m.mu.Lock()
	defer m.mu.Unlock()
	if ready {
		m.outageSince = time.Time{}
	} else if m.outageSince.IsZero() {
		m.outageSince = now
	}
	outage := !m.outageSince.IsZero() && now.Sub(m.outageSince) > m.cfg.LLMOutageMax
	for id, j := range m.jobs {
		switch j.status {
		case StatusRunning:
			if j.failReason != "" {
				continue
			}
			if now.Sub(j.started) > m.cfg.MaxRuntime {
				j.failReason = "sweep ran longer than server.sweeps.max_runtime"
				j.cancel()
			} else if outage {
				j.failReason = "model unreachable for longer than server.sweeps.llm_outage_max"
				j.cancel()
			}
		case StatusDone, StatusFailed, StatusCanceled:
			if (!j.fetched.IsZero() && now.Sub(j.fetched) > m.cfg.ResultGrace) || now.Sub(j.finished) > m.cfg.ResultTTL {
				delete(m.jobs, id)
			}
		}
	}
}

// Wait returns once the context given to Start has ended, every running
// job has stopped and deleted its data, and queued jobs' uploads are
// deleted too.
func (m *Manager) Wait() {
	m.loop.Wait()
	m.workers.Wait()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, j := range m.queue {
		_ = os.RemoveAll(j.dir)
	}
	m.queue = nil
}

func (m *Manager) cancelAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, j := range m.jobs {
		if j.cancel != nil {
			j.cancel()
		}
	}
}

// finished and exists are test helpers that don't start a grace period.
func (m *Manager) finished(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	return ok && !j.finished.IsZero()
}

func (m *Manager) exists(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.jobs[id]
	return ok
}

// Counts reports queued and running jobs, for metrics.
func (m *Manager) Counts() (queued, running int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.queue), m.running
}
