package atalaia

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/gorilla/mux"
	"github.com/juanfont/atalaia/internal/api"
	"github.com/juanfont/atalaia/internal/audit"
	"github.com/juanfont/atalaia/internal/detector"
	"github.com/juanfont/atalaia/internal/history"
	"github.com/juanfont/atalaia/internal/llm"
	"github.com/juanfont/atalaia/internal/metrics"
	"github.com/juanfont/atalaia/internal/sweeps"
	"github.com/juanfont/atalaia/internal/tree"
	"github.com/juanfont/atalaia/internal/types"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/rs/zerolog/log"
	"tailscale.com/tsnet"
)

// Version is overridden via -ldflags at build time. The CLI's `version`
// subcommand and the `/version` handler both read this value.
var Version = "dev"

type App struct {
	config        *types.Config
	mainServer    *http.Server
	hostServer    *http.Server // optional host listener when tsnet is enabled but not listen_only
	metricsServer *http.Server
	tsnetServer   *tsnet.Server
	audit         audit.Writer
	reachability  *llm.ReachabilityWatcher
	sweeps        *sweeps.Manager
	stopSweeps    context.CancelFunc
}

func NewAtalaiaApp(config *types.Config) *App {
	return &App{config: config}
}

func (a *App) Shutdown(ctx context.Context) error {
	var firstErr error
	track := func(err error, msg string) {
		if err != nil {
			log.Error().Err(err).Msg(msg)
			if firstErr == nil {
				firstErr = err
			}
		}
	}

	if a.mainServer != nil {
		log.Info().Msg("Shutting down main HTTP server")
		track(a.mainServer.Shutdown(ctx), "main HTTP shutdown")
	}
	if a.hostServer != nil {
		track(a.hostServer.Shutdown(ctx), "host listener shutdown")
	}
	if a.metricsServer != nil {
		track(a.metricsServer.Shutdown(ctx), "metrics HTTP shutdown")
	}
	if a.tsnetServer != nil {
		track(a.tsnetServer.Close(), "tsnet close")
	}
	if a.sweeps != nil {
		// Running sweeps stop and delete their repository data before
		// the process exits, as far as the shutdown deadline allows;
		// PrepareDir wipes anything left at the next start.
		a.stopSweeps()
		done := make(chan struct{})
		go func() { a.sweeps.Wait(); close(done) }()
		select {
		case <-done:
		case <-ctx.Done():
			track(ctx.Err(), "sweeps did not stop before the shutdown deadline")
		}
	}
	if a.reachability != nil {
		a.reachability.Stop()
	}
	if a.audit != nil {
		track(a.audit.Close(), "audit close")
	}
	return firstErr
}

// Close is a convenience method that calls Shutdown with a default timeout.
func (a *App) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return a.Shutdown(ctx)
}

func (a *App) Serve() error {
	dets, err := detector.BuildEnabled(a.config.Detectors)
	if err != nil {
		return err
	}
	for _, d := range dets {
		if k, ok := d.(*detector.Kingfisher); ok {
			go warmKingfisher(k, a.config.Detectors.ParallelTimeout)
		}
	}

	llmClient := llm.NewClient(a.config.LLM.Endpoint, a.config.LLM.Model, a.config.LLM.RequestTimeout)
	adjudicator, err := llm.NewAdjudicator(a.config.LLM, llmClient)
	if err != nil {
		return err
	}

	// Declared as the interface, assigned only inside the branch: a nil
	// *llm.DeepReader stored in the interface would be non-nil at the
	// API layer's nil check and panic on first use.
	var deepScanner api.DeepScanner
	if a.config.LLM.DeepScan.Enabled {
		deepReader, err := llm.NewDeepReader(a.config.LLM, llmClient, adjudicator.Semaphore())
		if err != nil {
			return fmt.Errorf("build deep reader: %w", err)
		}
		deepScanner = deepReader
	}

	a.reachability = llm.NewReachabilityWatcher(llmClient, a.config.LLM.HealthcheckInterval)
	a.reachability.Start()

	auditWriter, err := audit.New(a.config.Observability.Audit)
	if err != nil {
		return err
	}
	a.audit = auditWriter

	var treeStore *tree.Store
	if a.config.Server.Tree.Dir != "" {
		treeStore, err = tree.Open(a.config.Server.Tree.Dir)
		if err != nil {
			return fmt.Errorf("init tree scan mode: %w", err)
		}
		log.Info().Str("dir", treeStore.Dir()).Int("max_files", a.config.Server.Tree.MaxFiles).Int("max_inflight", a.config.Server.Tree.MaxInflight).Msg("Tree scan mode enabled")
	}

	if s := a.config.Server.Sweeps; s.Enabled {
		if err := sweeps.PrepareDir(s.Dir); err != nil {
			return fmt.Errorf("init sweeps: %w", err)
		}
		runCfg := sweeps.Config{
			MaxCommits:         s.MaxCommits,
			MaxCommitDiffBytes: s.MaxCommitDiffBytes,
			MaxFindings:        s.MaxFindings,
			MaxPromptTokens:    s.MaxPromptTokens,
			DetectTimeout:      s.DetectTimeout,
			Ready:              a.reachability.Ready,
			OutageMax:          s.LLMOutageMax,
		}
		run := func(ctx context.Context, repo *history.Repo, p sweeps.Progress) ([]sweeps.Finding, sweeps.Stats, error) {
			return sweeps.Run(ctx, repo, dets, adjudicator, runCfg, p)
		}
		reveal, model := a.config.Observability.Audit.RevealMatches, a.config.LLM.Model
		a.sweeps = sweeps.NewManager(s, run, sweeps.ManagerOptions{
			OnFinish: func(v sweeps.JobView, _ time.Duration) {
				metrics.ObserveSweep(string(v.Status), v.Stats.CommitsWalked, v.Stats.LLMTime)
				if v.Status != sweeps.StatusDone {
					return
				}
				if err := auditWriter.Write(sweeps.AuditEntry(v, reveal, model)); err != nil {
					log.Error().Err(err).Str("sweep_id", v.ID).Msg("audit write failed")
				}
			},
		})
		metrics.RegisterSweepGauges(a.sweeps.Counts)
		var sweepCtx context.Context
		sweepCtx, a.stopSweeps = context.WithCancel(context.Background())
		a.sweeps.Start(sweepCtx)
		log.Info().Str("dir", s.Dir).Int64("max_bundle_bytes", s.MaxBundleBytes).Int("max_running", s.MaxRunning).Msg("History sweeps enabled")
	}

	mainRouter := mux.NewRouter()
	if _, err := api.NewApp(context.Background(), api.Deps{
		Config:       a.config,
		Detectors:    dets,
		Adjudicator:  adjudicator,
		DeepScanner:  deepScanner,
		Reachability: a.reachability,
		Audit:        auditWriter,
		TreeStore:    treeStore,
		Sweeps:       a.sweeps,
		Version:      Version,
		Router:       mainRouter,
	}); err != nil {
		return err
	}

	a.mainServer = &http.Server{
		Handler:      mainRouter,
		ReadTimeout:  a.config.Server.ReadTimeout,
		WriteTimeout: a.config.Server.WriteTimeout,
		IdleTimeout:  a.config.Server.IdleTimeout,
	}

	// Metrics listener stays on the host network — scraping should
	// never traverse the tailnet even when /check does.
	if addr := a.config.Observability.MetricsAddr; addr != "" {
		metricsMux := http.NewServeMux()
		metricsMux.Handle("/metrics", promhttp.Handler())
		a.metricsServer = &http.Server{Addr: addr, Handler: metricsMux}
		go func() {
			log.Info().Str("addr", addr).Msg("Atalaia metrics listener")
			if err := a.metricsServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error().Err(err).Msg("metrics listener crashed")
			}
		}()
	}

	mainListener, err := a.buildMainListener()
	if err != nil {
		return err
	}

	log.Info().Str("addr", mainListenerAddr(mainListener)).Bool("tsnet", a.tsnetServer != nil).Msg("Atalaia HTTP server listening")
	if err := a.mainServer.Serve(mainListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// buildMainListener returns the net.Listener the main router serves on.
// When tailscale is enabled, the listener is the tsnet listener (and
// optionally an additional host listener bound concurrently). When
// disabled, it's a plain host listener.
func (a *App) buildMainListener() (net.Listener, error) {
	ts := a.config.Tailscale
	if !ts.Enabled {
		return net.Listen("tcp", a.config.Server.Listen)
	}

	authKey := ts.AuthKey // resolved from ATALAIA_TAILSCALE_AUTH_KEY by viper
	if authKey == "" {
		return nil, fmt.Errorf("tailscale.enabled but ATALAIA_TAILSCALE_AUTH_KEY is not set")
	}

	a.tsnetServer = &tsnet.Server{
		Hostname:   ts.Hostname,
		Dir:        ts.StateDir,
		AuthKey:    authKey,
		ControlURL: ts.ControlURL,
		Ephemeral:  ts.Ephemeral,
	}
	if err := a.tsnetServer.Start(); err != nil {
		return nil, fmt.Errorf("tsnet start: %w", err)
	}

	tailnetListener, err := a.tsnetServer.Listen("tcp", listenPort(a.config.Server.Listen))
	if err != nil {
		return nil, fmt.Errorf("tsnet listen: %w", err)
	}

	if ts.ListenOnly {
		return tailnetListener, nil
	}

	// Bind a host listener alongside the tailnet listener. Use a
	// dedicated *http.Server so Shutdown can stop it independently.
	hostListener, err := net.Listen("tcp", a.config.Server.Listen)
	if err != nil {
		tailnetListener.Close()
		return nil, fmt.Errorf("host listen: %w", err)
	}
	a.hostServer = &http.Server{
		Handler:      a.mainServer.Handler,
		ReadTimeout:  a.mainServer.ReadTimeout,
		WriteTimeout: a.mainServer.WriteTimeout,
		IdleTimeout:  a.mainServer.IdleTimeout,
	}
	go func() {
		log.Info().Str("addr", a.config.Server.Listen).Msg("Atalaia host listener (alongside tsnet)")
		if err := a.hostServer.Serve(hostListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error().Err(err).Msg("host listener crashed")
		}
	}()
	return tailnetListener, nil
}

// listenPort extracts ":port" from "host:port"; tsnet's Listen ignores
// the host portion and binds to the tailnet address, but the port has
// to come from somewhere.
func listenPort(listen string) string {
	if _, port, err := net.SplitHostPort(listen); err == nil {
		return ":" + port
	}
	return listen
}

func mainListenerAddr(l net.Listener) string {
	if l == nil {
		return ""
	}
	return l.Addr().String()
}

// warmKingfisher compiles kingfisher's rules into its cache in the
// background, so the first scan after a start does not spend about 10s
// compiling and run out of detectors.parallel_timeout.
func warmKingfisher(k *detector.Kingfisher, scanTimeout time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	res, err := k.Warm(ctx)
	if err != nil {
		log.Error().Err(err).Dur("took", res.Took).Msg("kingfisher warm-up failed")
		return
	}
	if !res.CacheUsable {
		log.Warn().Dur("took", res.Took).Dur("detector_timeout", scanTimeout).
			Msg("kingfisher refused its rule cache directory (it must be owned by this user, and no directory in its path writable by group or others); every scan recompiles its rules, about 10s, and may time out. Set detectors.kingfisher.rule_cache_dir")
		return
	}
	log.Info().Dur("took", res.Took).Msg("kingfisher rule cache warm")
}
