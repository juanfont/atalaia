package api

import (
	"context"
	"time"

	"github.com/gorilla/mux"
	"github.com/juanfont/atalaia/internal/audit"
	"github.com/juanfont/atalaia/internal/detector"
	"github.com/juanfont/atalaia/internal/llm"
	"github.com/juanfont/atalaia/internal/sweeps"
	"github.com/juanfont/atalaia/internal/tree"
	"github.com/juanfont/atalaia/internal/types"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// Adjudicator is the seam between the API layer and internal/llm.
// *llm.Adjudicator implements it; tests substitute a fake.
type Adjudicator interface {
	Adjudicate(ctx context.Context, diff []byte, deduped []detector.DedupedFinding) (llm.AdjudicateResult, error)
	AdjudicateTree(ctx context.Context, files []detector.TreeFile, deduped []detector.DedupedFinding) (llm.AdjudicateResult, error)
	Review(ctx context.Context, diff []byte, discoveries []llm.Discovery, wait time.Duration) (llm.ReviewResult, error)
	Probe(ctx context.Context) error
	PromptFingerprint() string
}

// DeepScanner is the seam for the opt-in deep read. *llm.DeepReader
// implements it; tests substitute a fake. It is nil when the operator
// disabled deep scan, in which case a deep request still succeeds and
// reports ran: false rather than failing.
type DeepScanner interface {
	Scan(ctx context.Context, diff []byte, findings int) (llm.DeepResult, error)
	PromptFingerprint() string
}

// Reachability is the seam for /readyz. *llm.ReachabilityWatcher
// implements it by polling the LLM in the background; tests fake it.
// Returns true when the last cached probe was both successful and
// recent.
type Reachability interface {
	Ready() bool
}

// Deps bundles everything the API layer needs from the lifecycle owner.
// Keeping this in one struct keeps the call site readable as the dep
// list grows (LLM client lands in milestone 4).
type Deps struct {
	Config       *types.Config
	Detectors    []detector.Detector
	Adjudicator  Adjudicator
	DeepScanner  DeepScanner
	Reachability Reachability
	Audit        audit.Writer
	TreeStore    *tree.Store
	// Sweeps runs /sweeps jobs; nil when sweeps are disabled.
	Sweeps  *sweeps.Manager
	Version string
	Router  *mux.Router
}

type App struct {
	config       *types.Config
	detectors    []detector.Detector
	detectSem    chan struct{} // bounds concurrent detector scans; nil = unbounded
	adjudicator  Adjudicator
	deepScanner  DeepScanner
	reachability Reachability
	audit        audit.Writer
	treeStore    *tree.Store
	treeSem      chan struct{} // bounds concurrent /scan/tree requests
	sweeps       *sweeps.Manager
	version      string
	logger       zerolog.Logger
}

// NewApp registers the API handlers on the shared router. The LLM
// client and observability hooks are folded in by later milestones;
// the signature is intentionally stable across them.
func NewApp(_ context.Context, d Deps) (*App, error) {
	auditWriter := d.Audit
	if auditWriter == nil {
		auditWriter = audit.Nop()
	}
	var detectSem chan struct{}
	if n := d.Config.Detectors.MaxConcurrentScans; n > 0 {
		detectSem = make(chan struct{}, n)
	}
	var treeSem chan struct{}
	if d.TreeStore != nil {
		n := d.Config.Server.Tree.MaxInflight
		if n < 1 {
			n = 1
		}
		treeSem = make(chan struct{}, n)
	}
	app := &App{
		config:       d.Config,
		detectors:    d.Detectors,
		detectSem:    detectSem,
		adjudicator:  d.Adjudicator,
		deepScanner:  d.DeepScanner,
		reachability: d.Reachability,
		audit:        auditWriter,
		treeStore:    d.TreeStore,
		treeSem:      treeSem,
		sweeps:       d.Sweeps,
		version:      d.Version,
		logger:       log.Logger,
	}
	creds := credentials(d.Config.Server)
	if len(d.Config.Fingerprint.Key) > 0 && !anyFingerprints(creds) {
		app.logger.Warn().Msg("fingerprints are off: a fingerprint key is set but no client may receive them; declare one under server.clients with fingerprints: true")
	}
	d.Router.HandleFunc("/check", bearerAuth(creds, app.Check)).Methods("POST")
	if d.TreeStore != nil {
		d.Router.HandleFunc("/scan/tree", bearerAuth(creds, app.ScanTree)).Methods("POST")
	}
	if d.Sweeps != nil {
		d.Router.HandleFunc("/sweeps", bearerAuth(creds, requireSweeps(app.SubmitSweep))).Methods("POST")
		d.Router.HandleFunc("/sweeps/{id}", bearerAuth(creds, requireSweeps(app.GetSweep))).Methods("GET")
		d.Router.HandleFunc("/sweeps/{id}", bearerAuth(creds, requireSweeps(app.DeleteSweep))).Methods("DELETE")
	}
	d.Router.HandleFunc("/healthz", app.Healthz).Methods("GET")
	d.Router.HandleFunc("/readyz", app.Readyz).Methods("GET")
	d.Router.HandleFunc("/version", app.Version).Methods("GET")
	return app, nil
}
