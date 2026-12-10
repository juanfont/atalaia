package types

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/juanfont/atalaia/internal/tree"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/viper"
	"go.yaml.in/yaml/v3"
)

const (
	JSONLogFormat = "json"
	TextLogFormat = "text"
)

type Config struct {
	Server        ServerConfig
	Detectors     DetectorsConfig
	LLM           LLMConfig
	Observability ObservabilityConfig
	Tailscale     TailscaleConfig
	Fingerprint   FingerprintConfig
	Log           LogConfig
}

type ServerConfig struct {
	Listen       string
	ReadTimeout  time.Duration
	WriteTimeout time.Duration
	IdleTimeout  time.Duration
	MaxBodyBytes int64
	// AuthToken, when non-empty, gates /check with
	// Authorization: Bearer <token>. /healthz, /readyz, /version stay
	// open so orchestrator probes work without secrets. Set this via
	// the environment (ATALAIA_SERVER_AUTH_TOKEN) — never the YAML.
	// It acts as the client "legacy", without fingerprints.
	AuthToken string
	// Clients are the named callers allowed on /check and /scan/tree.
	// The YAML lists names and capabilities; each token comes from
	// ATALAIA_CLIENT_<NAME>_TOKEN only.
	Clients []ClientConfig
	// Tree configures POST /scan/tree (RAM-backed directory scanning).
	// Off when Tree.Dir is empty.
	Tree TreeConfig
	// Sweeps configures /sweeps, history scans of uploaded git bundles.
	Sweeps SweepsConfig
}

// SweepsConfig controls /sweeps. Each job's repository data lives in a
// directory under Dir for the life of the job only; Dir is meant to be a
// throwaway encrypted volume (see docs/deployment.md).
type SweepsConfig struct {
	Enabled            bool
	Dir                string
	MaxBundleBytes     int64
	MaxObjectBytes     int64
	MinFreeBytes       int64
	MaxRunning         int
	QueueMax           int
	MaxCommits         int
	MaxCommitDiffBytes int
	MaxFindings        int
	MaxPromptTokens    int
	DetectTimeout      time.Duration
	// UploadTimeout replaces server.read_timeout and write_timeout for
	// POST /sweeps: a bundle of gigabytes takes minutes to upload.
	UploadTimeout time.Duration
	LLMOutageMax  time.Duration
	MaxRuntime    time.Duration
	ResultGrace   time.Duration
	ResultTTL     time.Duration
}

// TreeConfig controls POST /scan/tree. Secrets in a tree request must
// never land on persistent disk, so Dir is verified to reside on tmpfs
// at startup. Empty Dir disables tree mode.
type TreeConfig struct {
	Dir         string
	MaxFiles    int
	MaxInflight int
	// DetectTimeout bounds each detector's scan of one tree request. It
	// replaces detectors.parallel_timeout, which is sized for diffs.
	DetectTimeout time.Duration
}

// ClientConfig is one caller of /check. Fingerprints lets it read the
// keyed fingerprint of what it submits. Off by default: a client that
// can submit a guessed value and read its fingerprint can test that
// guess against any fingerprint stored elsewhere.
type ClientConfig struct {
	Name         string
	Token        string
	Fingerprints bool
	// Sweeps lets the client upload repositories to /sweeps.
	Sweeps bool
}

// MinClientTokenBytes is the shortest client token accepted: 256 bits,
// as from `openssl rand -base64 32`. server.auth_token predates it and
// only warns.
const MinClientTokenBytes = 32

// LegacyClientName names the caller authenticated by server.auth_token.
// It is reserved so no declared client can take it.
const LegacyClientName = "legacy"

// clientNameRE keeps names lowercase words joined by single hyphens, so
// every name maps to a distinct environment variable.
var clientNameRE = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// MaxClientNameLen caps names below the shortest token. A hex token fits
// clientNameRE, and a valid name is printed in errors and logs, so a
// token pasted as a name must fail validation and stay unprinted.
const MaxClientNameLen = MinClientTokenBytes - 1

func validClientName(name string) bool {
	return len(name) <= MaxClientNameLen && clientNameRE.MatchString(name)
}

// ClientTokenEnv is the environment variable holding a client's token.
func ClientTokenEnv(name string) string {
	return "ATALAIA_CLIENT_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_")) + "_TOKEN"
}

type DetectorsConfig struct {
	Enabled []string
	// ParallelTimeout bounds a single detector scan, measured from
	// when the detector starts scanning (after acquiring its slot),
	// not from request arrival. It guards a hung/runaway scan; it does
	// not bound queue wait (that's the client's request deadline).
	ParallelTimeout time.Duration
	// MaxConcurrentScans caps how many *subprocess* detector scans
	// (trufflehog, kingfisher) run at once across all in-flight
	// requests. Each pays its full startup cost per invocation, so an
	// unbounded burst of concurrent /check calls fan-bombs the host
	// with processes. In-process detectors (gitleaks) are exempt and
	// always run immediately. Default GOMAXPROCS: enough overlap to
	// drain a burst within the client's timeout, still bounded to the
	// available cores. <= 0 means unbounded.
	//
	// Note: queue wait does NOT count against ParallelTimeout — the
	// per-scan clock starts once a detector holds its slot — so a
	// modest cap no longer risks killing requests that merely queued.
	MaxConcurrentScans int
	Gitleaks           GitleaksConfig
	Trufflehog         TrufflehogConfig
	Kingfisher         KingfisherConfig
}

type GitleaksConfig struct {
	// Config is a path to a gitleaks TOML config (custom rules, allowlists).
	// When empty, gitleaks's built-in default ruleset is used.
	Config string
	// MaxTargetMegaBytes caps per-file size; 0 means no cap.
	MaxTargetMegaBytes int
	// IgnorePath points at a .gitleaksignore file.
	IgnorePath string
	// Baseline points at a gitleaks baseline JSON to subtract from results.
	Baseline string
}

type TrufflehogConfig struct {
	Binary string
	// Verify toggles trufflehog's --no-verification flag. Default false
	// (no outbound calls). Setting true breaks the no-egress posture.
	Verify bool
	// Config is a path to a trufflehog YAML config (custom detectors, etc).
	Config string
	// IncludeDetectors / ExcludeDetectors map directly to trufflehog's
	// --include-detectors / --exclude-detectors flags.
	IncludeDetectors []string
	ExcludeDetectors []string
	// ExcludePaths is a file of newline-separated path regexes, passed
	// as --exclude-paths to /scan/tree's filesystem scan only. trufflehog
	// stdin (/check) rejects the flag, so it must not go in ExtraArgs.
	ExcludePaths string
	// ExtraArgs is an escape hatch for any flag we don't model.
	// Appended after the modeled flags, before the trailing source argument.
	// It reaches both stdin (/check) and filesystem (/scan/tree) scans.
	ExtraArgs []string
}

type KingfisherConfig struct {
	Binary string
	// Rules is a path to extra kingfisher rules (--rules-path).
	Rules string
	// Confidence sets the minimum confidence ("low" | "medium" | "high").
	Confidence string
	// Validate lets kingfisher check findings against live provider
	// APIs. Default false (--no-validate): no outbound calls.
	Validate bool
	// TmpDir becomes kingfisher's TMPDIR. kingfisher copies stdin to a
	// temporary file before scanning, so this must be tmpfs or every
	// diff lands on disk. Default /dev/shm.
	TmpDir string
	// RuleCacheDir holds kingfisher's compiled rules (--rule-cache-dir).
	// Empty uses kingfisher's default, $HOME/.cache/kingfisher. Every
	// directory in its path must be owned by the service user and not
	// writable by group or others, or kingfisher ignores it and spends
	// about 10s recompiling on every scan.
	RuleCacheDir string
	// ExtraArgs is an escape hatch for any flag we don't model.
	ExtraArgs []string
}

type LLMConfig struct {
	// EnableThinking is an optional backend chat-template override. Nil leaves
	// backend defaults untouched; false explicitly disables reasoning.
	EnableThinking *bool
	// ThinkingTokenBudget caps reasoning tokens per LLM call when
	// EnableThinking is true. 0 (default) sends no cap. Gemma 4 with
	// thinking on occasionally reasons until max_tokens and never
	// answers; vLLM then fails the forced tool call with a 500. A cap
	// below context_budget.output_tokens makes vLLM close the thinking
	// block and leaves room for the answer. Needs vLLM started with
	// --reasoning-config naming the model's thinking delimiters, or
	// every request is rejected.
	ThinkingTokenBudget   int
	Endpoint              string
	Model                 string
	MaxInflight           int
	QueueMax              int
	RequestTimeout        time.Duration
	HealthcheckInterval   time.Duration
	Profile               string
	MaxFindingsPerRequest int
	// MaxFindingsPerCall caps how many findings go into a single LLM
	// request. It is internal batching, NOT a client-visible limit:
	// every finding is still adjudicated and returned, just split across
	// ceil(N/MaxFindingsPerCall) calls whose verdicts are merged. Small
	// models reliably return a verdict per finding only up to ~10-15;
	// beyond that the tail comes back with no/mismatched ids and gets
	// gap-filled (conservatively "confirmed"), producing false alerts on
	// large commits. <= 0 disables batching by count (old behaviour).
	// Distinct from MaxFindingsPerRequest, which truncates.
	MaxFindingsPerCall int
	ContextBudget      ContextBudgetConfig
	Profiles           map[string]LLMProfile
	// UseTools routes adjudication through the OpenAI tool-calling
	// path: atalaia sends the verdict shape as a function-calling
	// tool and parses tool_calls instead of message content. Default
	// true. Set false only for backends without a registered
	// tool-call parser (some hosted providers, certain Ollama /
	// llama.cpp builds, vLLM without `--tool-call-parser`); the
	// content-parsing fallback then takes over.
	UseTools bool
	DeepScan DeepScanConfig
}

// DeepScanConfig controls the opt-in second LLM pass that reads the
// diff cold and reports credentials no detector flagged. Off by
// default: it costs an LLM call on every request that asks for it,
// including requests with zero detector findings.
type DeepScanConfig struct {
	// SourceLiterals offers exact escaped source values by ID. Off by default.
	SourceLiterals bool

	Enabled bool
	// Review sends every grounded discovery through the adjudicator,
	// the same default-dismiss judgement detector findings get, and
	// keeps only the confirmed ones. The deep read proposes, the
	// adjudicator decides: one recall-posture call can no longer raise
	// an alert on its own.
	Review bool
	// WindowTokens is the token budget for ONE window of added lines.
	// Deliberately smaller than llm.context_budget.input_tokens: the
	// adjudication prompt judges a candidate handed to it, while the
	// deep read hunts a needle, and measured recall on a buried secret
	// drops sharply as the window grows (3/5 at ~20k tokens per window
	// vs 5/5 at ~4k on the same diff). <= 0 falls back to the context
	// budget.
	WindowTokens int
	// MaxWindows caps how many windows of added lines get scanned. Past
	// the cap, coverage stops and stats report truncated. Windows hold
	// at most one file each and are sized by WindowTokens, so a
	// many-file diff needs a generous cap: one window is one LLM call,
	// and a call is roughly 200ms.
	MaxWindows int
	// MaxCandidates caps candidates accepted from one LLM call. Extras
	// are discarded before grounding, guarding a runaway model.
	MaxCandidates int
	// Profile names the entry in llm.profiles holding the deep
	// templates. Distinct from llm.profile: the two prompts have
	// opposite postures and are tuned separately.
	Profile string
	// RequireFindings limits the deep read to diffs that already carry
	// at least one detector finding. Set true when cold recall over
	// clean diffs proves too noisy for the deployment, or to cut deep
	// volume to the fraction of pushes the detectors flagged.
	RequireFindings bool
	// MaxAddedLines skips the deep read on diffs with more added lines
	// than this. 0 means no limit. A load-shedding lever: the biggest
	// diffs cost the most windows and are the likeliest to truncate.
	MaxAddedLines int
	// SampleRate runs the deep read on this fraction of eligible
	// requests, 0 < rate <= 1. 1 means every request. Another
	// load-shedding lever; a skipped request reports it as skipped.
	SampleRate float64
	// AdmissionWait is how long the deep read will wait for a free LLM
	// slot before deferring. It never queues: if any adjudication is
	// already waiting for the slot, the deep read defers at once
	// regardless of this value. The wait only lets it catch a slot
	// between short calls on a lightly loaded server.
	AdmissionWait time.Duration
}

type ContextBudgetConfig struct {
	InputTokens         int
	OutputTokens        int
	FindingContextLines int
}

type LLMProfile struct {
	SystemTemplate string
	UserTemplate   string
	ResponseFormat string
}

type ObservabilityConfig struct {
	LogLevel    string
	MetricsAddr string
	Audit       AuditConfig
}

// AuditConfig is opt-in (default Enabled=false). When enabled, Atalaia
// appends one JSONL entry per /check request to Path. RevealMatches
// is the explicit opt-in to write raw matched values instead of
// preview-redacted strings — leave false unless the deployment has a
// real reason to log unredacted secrets.
type AuditConfig struct {
	Enabled       bool
	Path          string
	RevealMatches bool
}

type TailscaleConfig struct {
	Enabled    bool
	Hostname   string
	StateDir   string
	AuthKey    string
	ControlURL string
	Ephemeral  bool
	ListenOnly bool
}

// FingerprintConfig keys the HMAC that identifies a finding's value
// across places. An empty Key turns fingerprints off. The key comes from
// ATALAIA_FINGERPRINT_KEY only, never the YAML.
type FingerprintConfig struct {
	Key     []byte
	Version string
}

// fingerprintVersionRE keeps the version safe to print in a fingerprint.
var fingerprintVersionRE = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// MinFingerprintKeyBytes is the shortest key accepted.
const MinFingerprintKeyBytes = 32

type LogConfig struct {
	Format     string
	Level      zerolog.Level
	WithCaller bool
}

// ReadViperConfig prepares and loads the Atalaia configuration into Viper.
// It sets defaults, reads the configuration file and environment variables.
// The configuration is not validated; the caller should invoke GetConfig
// to obtain a validated *Config.
// Stolen from Headscale :)
func ReadViperConfig(path string, isFile bool) error {
	log.Debug().Msg("Reading config")
	if isFile {
		viper.SetConfigFile(path)
	} else {
		viper.SetConfigName("atalaia")
		if path == "" {
			viper.AddConfigPath("/etc/atalaia/")
			viper.AddConfigPath("$HOME/.atalaia")
			viper.AddConfigPath(".")
		} else {
			viper.AddConfigPath(path)
		}
	}

	viper.SetEnvPrefix("atalaia")
	viper.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	viper.AutomaticEnv()

	setDefaults()

	if err := viper.ReadInConfig(); err != nil {
		return err
	}
	return nil
}

func setDefaults() {
	// server
	viper.SetDefault("server.listen", "0.0.0.0:8080")
	viper.SetDefault("server.read_timeout", "30s")
	viper.SetDefault("server.write_timeout", "120s")
	viper.SetDefault("server.idle_timeout", "120s")
	viper.SetDefault("server.max_body_bytes", int64(10*1024*1024))
	viper.SetDefault("server.tree.dir", "")
	viper.SetDefault("server.tree.max_files", 2000)
	viper.SetDefault("server.tree.max_inflight", 1)
	viper.SetDefault("server.tree.detect_timeout", 60*time.Second)
	viper.SetDefault("server.sweeps.enabled", false)
	viper.SetDefault("server.sweeps.dir", "/var/lib/atalaia/sweeps")
	viper.SetDefault("server.sweeps.max_bundle_bytes", "4GiB")
	viper.SetDefault("server.sweeps.min_free_bytes", "10GiB")
	viper.SetDefault("server.sweeps.max_object_bytes", "512MiB")
	viper.SetDefault("server.sweeps.max_running", 1)
	viper.SetDefault("server.sweeps.queue_max", 2)
	viper.SetDefault("server.sweeps.max_commits", 500000)
	viper.SetDefault("server.sweeps.max_commit_diff_bytes", "1MiB")
	viper.SetDefault("server.sweeps.max_findings", 2000)
	viper.SetDefault("server.sweeps.max_prompt_tokens", 8000)
	viper.SetDefault("server.sweeps.detect_timeout", 60*time.Second)
	viper.SetDefault("server.sweeps.llm_outage_max", 30*time.Minute)
	viper.SetDefault("server.sweeps.upload_timeout", 30*time.Minute)
	viper.SetDefault("server.sweeps.max_runtime", 24*time.Hour)
	viper.SetDefault("server.sweeps.result_grace", 10*time.Minute)
	viper.SetDefault("server.sweeps.result_ttl", 24*time.Hour)

	// detectors
	viper.SetDefault("detectors.enabled", []string{"gitleaks", "trufflehog"})
	viper.SetDefault("detectors.parallel_timeout", "10s")
	viper.SetDefault("detectors.max_concurrent_scans", runtime.GOMAXPROCS(0))
	viper.SetDefault("detectors.trufflehog.binary", "trufflehog")
	viper.SetDefault("detectors.trufflehog.verify", false)
	viper.SetDefault("detectors.kingfisher.binary", "kingfisher")
	viper.SetDefault("detectors.kingfisher.tmp_dir", "/dev/shm")

	// llm
	viper.SetDefault("llm.max_inflight", 1)
	viper.SetDefault("llm.queue_max", 16)
	viper.SetDefault("llm.request_timeout", "90s")
	viper.SetDefault("llm.healthcheck_interval", "30s")
	viper.SetDefault("llm.profile", "gemma4")
	viper.SetDefault("llm.max_findings_per_request", 200)
	viper.SetDefault("llm.max_findings_per_call", 10)
	viper.SetDefault("llm.context_budget.input_tokens", 80000)
	viper.SetDefault("llm.context_budget.output_tokens", 8000)
	viper.SetDefault("llm.context_budget.finding_context_lines", 30)
	viper.SetDefault("llm.use_tools", true)
	viper.SetDefault("llm.deep_scan.enabled", false)
	viper.SetDefault("llm.deep_scan.review", true)
	viper.SetDefault("llm.deep_scan.window_tokens", 4000)
	viper.SetDefault("llm.deep_scan.max_windows", 48)
	viper.SetDefault("llm.deep_scan.max_candidates", 50)
	viper.SetDefault("llm.deep_scan.source_literals", false)
	viper.SetDefault("llm.deep_scan.profile", "gemma4_deep")
	viper.SetDefault("llm.deep_scan.require_findings", false)
	viper.SetDefault("llm.deep_scan.max_added_lines", 0)
	viper.SetDefault("llm.deep_scan.sample_rate", 1.0)
	viper.SetDefault("llm.deep_scan.admission_wait", "1s")

	// observability
	viper.SetDefault("observability.log_level", "info")
	viper.SetDefault("observability.metrics_addr", "0.0.0.0:9090")

	// tailscale
	viper.SetDefault("tailscale.enabled", false)
	viper.SetDefault("tailscale.hostname", "atalaia")
	viper.SetDefault("tailscale.state_dir", "/var/lib/atalaia/tsnet")
	viper.SetDefault("tailscale.ephemeral", false)
	viper.SetDefault("tailscale.listen_only", true)

	// fingerprint
	viper.SetDefault("fingerprint.version", "v1")

	// log (compat with the existing block)
	viper.SetDefault("log.level", "info")
	viper.SetDefault("log.format", TextLogFormat)
	viper.SetDefault("log.with_caller", false)
}

// GetConfig assembles a *Config from the values already loaded by
// ReadViperConfig, applies the logging side effects (global level), and
// validates required fields.
func GetConfig() (*Config, error) {
	log.Debug().Msg("Creating config struct")

	cfg := &Config{
		Server:        readServerConfig(),
		Detectors:     readDetectorsConfig(),
		LLM:           readLLMConfig(),
		Observability: readObservabilityConfig(),
		Tailscale:     readTailscaleConfig(),
		Fingerprint:   readFingerprintConfig(),
		Log:           readLogConfig(),
	}

	clients, err := readClients()
	if err != nil {
		return nil, err
	}
	cfg.Server.Clients = clients
	sweeps, err := readSweepsConfig()
	if err != nil {
		return nil, err
	}
	cfg.Server.Sweeps = sweeps

	zerolog.SetGlobalLevel(cfg.Log.Level)

	if err := validateConfig(cfg); err != nil {
		return nil, err
	}
	if n := len(cfg.Server.AuthToken); n > 0 && n < MinClientTokenBytes {
		log.Warn().Msgf("server.auth_token is %d bytes, under the %d a client token needs; replace it with a named client under server.clients", n, MinClientTokenBytes)
	}
	return cfg, nil
}

func readSweepsConfig() (SweepsConfig, error) {
	s := SweepsConfig{
		Enabled:         viper.GetBool("server.sweeps.enabled"),
		Dir:             strings.TrimSpace(viper.GetString("server.sweeps.dir")),
		MaxRunning:      viper.GetInt("server.sweeps.max_running"),
		QueueMax:        viper.GetInt("server.sweeps.queue_max"),
		MaxCommits:      viper.GetInt("server.sweeps.max_commits"),
		MaxFindings:     viper.GetInt("server.sweeps.max_findings"),
		MaxPromptTokens: viper.GetInt("server.sweeps.max_prompt_tokens"),
		DetectTimeout:   viper.GetDuration("server.sweeps.detect_timeout"),
		LLMOutageMax:    viper.GetDuration("server.sweeps.llm_outage_max"),
		UploadTimeout:   viper.GetDuration("server.sweeps.upload_timeout"),
		MaxRuntime:      viper.GetDuration("server.sweeps.max_runtime"),
		ResultGrace:     viper.GetDuration("server.sweeps.result_grace"),
		ResultTTL:       viper.GetDuration("server.sweeps.result_ttl"),
	}
	var err error
	if s.MaxBundleBytes, err = byteSize("server.sweeps.max_bundle_bytes"); err != nil {
		return s, err
	}
	if s.MinFreeBytes, err = byteSize("server.sweeps.min_free_bytes"); err != nil {
		return s, err
	}
	if s.MaxObjectBytes, err = byteSize("server.sweeps.max_object_bytes"); err != nil {
		return s, err
	}
	n, err := byteSize("server.sweeps.max_commit_diff_bytes")
	if err != nil {
		return s, err
	}
	s.MaxCommitDiffBytes = int(n)
	return s, nil
}

// byteSize reads a size as an integer byte count or with a KiB, MiB,
// GiB or TiB suffix.
func byteSize(key string) (int64, error) {
	raw := strings.TrimSpace(viper.GetString(key))
	mult := int64(1)
	for _, u := range []struct {
		suffix string
		mult   int64
	}{{"KiB", 1 << 10}, {"MiB", 1 << 20}, {"GiB", 1 << 30}, {"TiB", 1 << 40}} {
		if strings.HasSuffix(raw, u.suffix) {
			raw, mult = strings.TrimSpace(strings.TrimSuffix(raw, u.suffix)), u.mult
			break
		}
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s: want a byte count such as 1048576 or 1MiB", key)
	}
	return n * mult, nil
}

func readServerConfig() ServerConfig {
	return ServerConfig{
		Listen:       viper.GetString("server.listen"),
		ReadTimeout:  viper.GetDuration("server.read_timeout"),
		WriteTimeout: viper.GetDuration("server.write_timeout"),
		IdleTimeout:  viper.GetDuration("server.idle_timeout"),
		MaxBodyBytes: viper.GetInt64("server.max_body_bytes"),
		AuthToken:    viper.GetString("server.auth_token"),
		Tree: TreeConfig{
			Dir:           strings.TrimSpace(viper.GetString("server.tree.dir")),
			MaxFiles:      viper.GetInt("server.tree.max_files"),
			MaxInflight:   viper.GetInt("server.tree.max_inflight"),
			DetectTimeout: viper.GetDuration("server.tree.detect_timeout"),
		},
	}
}

// readClients reads the declared names and capabilities from
// server.clients and each token from its environment variable. Any
// token in the YAML is ignored here and refused by
// ValidateAuthKeyNotInFile.
func readClients() ([]ClientConfig, error) {
	var declared []struct {
		Name         string `mapstructure:"name"`
		Fingerprints bool   `mapstructure:"fingerprints"`
		Sweeps       bool   `mapstructure:"sweeps"`
	}
	if err := viper.UnmarshalKey("server.clients", &declared); err != nil {
		// The decoder's error quotes the offending value, which may be a
		// pasted token: say what is expected instead.
		return nil, errors.New("server.clients: each entry takes name, a string, and fingerprints and sweeps, true or false")
	}
	var out []ClientConfig
	for _, d := range declared {
		out = append(out, ClientConfig{
			Name:         d.Name,
			Token:        strings.TrimSpace(os.Getenv(ClientTokenEnv(d.Name))),
			Fingerprints: d.Fingerprints,
			Sweeps:       d.Sweeps,
		})
	}
	return out, nil
}

func readDetectorsConfig() DetectorsConfig {
	return DetectorsConfig{
		Enabled:            viper.GetStringSlice("detectors.enabled"),
		ParallelTimeout:    viper.GetDuration("detectors.parallel_timeout"),
		MaxConcurrentScans: viper.GetInt("detectors.max_concurrent_scans"),
		Gitleaks: GitleaksConfig{
			Config:             viper.GetString("detectors.gitleaks.config"),
			MaxTargetMegaBytes: viper.GetInt("detectors.gitleaks.max_target_megabytes"),
			IgnorePath:         viper.GetString("detectors.gitleaks.ignore_path"),
			Baseline:           viper.GetString("detectors.gitleaks.baseline"),
		},
		Trufflehog: TrufflehogConfig{
			Binary:           viper.GetString("detectors.trufflehog.binary"),
			Verify:           viper.GetBool("detectors.trufflehog.verify"),
			Config:           viper.GetString("detectors.trufflehog.config"),
			IncludeDetectors: viper.GetStringSlice("detectors.trufflehog.include_detectors"),
			ExcludeDetectors: viper.GetStringSlice("detectors.trufflehog.exclude_detectors"),
			ExcludePaths:     viper.GetString("detectors.trufflehog.exclude_paths"),
			ExtraArgs:        viper.GetStringSlice("detectors.trufflehog.extra_args"),
		},
		Kingfisher: KingfisherConfig{
			Binary:       viper.GetString("detectors.kingfisher.binary"),
			Rules:        viper.GetString("detectors.kingfisher.rules"),
			Confidence:   viper.GetString("detectors.kingfisher.confidence"),
			Validate:     viper.GetBool("detectors.kingfisher.validate"),
			TmpDir:       strings.TrimSpace(viper.GetString("detectors.kingfisher.tmp_dir")),
			RuleCacheDir: strings.TrimSpace(viper.GetString("detectors.kingfisher.rule_cache_dir")),
			ExtraArgs:    viper.GetStringSlice("detectors.kingfisher.extra_args"),
		},
	}
}

func readLLMConfig() LLMConfig {
	c := LLMConfig{
		Endpoint:              viper.GetString("llm.endpoint"),
		Model:                 viper.GetString("llm.model"),
		MaxInflight:           viper.GetInt("llm.max_inflight"),
		QueueMax:              viper.GetInt("llm.queue_max"),
		RequestTimeout:        viper.GetDuration("llm.request_timeout"),
		HealthcheckInterval:   viper.GetDuration("llm.healthcheck_interval"),
		Profile:               viper.GetString("llm.profile"),
		MaxFindingsPerRequest: viper.GetInt("llm.max_findings_per_request"),
		MaxFindingsPerCall:    viper.GetInt("llm.max_findings_per_call"),
		ContextBudget: ContextBudgetConfig{
			InputTokens:         viper.GetInt("llm.context_budget.input_tokens"),
			OutputTokens:        viper.GetInt("llm.context_budget.output_tokens"),
			FindingContextLines: viper.GetInt("llm.context_budget.finding_context_lines"),
		},
		Profiles: map[string]LLMProfile{},
		UseTools: viper.GetBool("llm.use_tools"),
		DeepScan: DeepScanConfig{
			SourceLiterals:  viper.GetBool("llm.deep_scan.source_literals"),
			Enabled:         viper.GetBool("llm.deep_scan.enabled"),
			Review:          viper.GetBool("llm.deep_scan.review"),
			WindowTokens:    viper.GetInt("llm.deep_scan.window_tokens"),
			MaxWindows:      viper.GetInt("llm.deep_scan.max_windows"),
			MaxCandidates:   viper.GetInt("llm.deep_scan.max_candidates"),
			Profile:         viper.GetString("llm.deep_scan.profile"),
			RequireFindings: viper.GetBool("llm.deep_scan.require_findings"),
			MaxAddedLines:   viper.GetInt("llm.deep_scan.max_added_lines"),
			SampleRate:      viper.GetFloat64("llm.deep_scan.sample_rate"),
			AdmissionWait:   viper.GetDuration("llm.deep_scan.admission_wait"),
		},
	}

	c.ThinkingTokenBudget = viper.GetInt("llm.thinking_token_budget")
	if viper.IsSet("llm.enable_thinking") {
		enabled := viper.GetBool("llm.enable_thinking")
		c.EnableThinking = &enabled
	}

	raw := viper.GetStringMap("llm.profiles")
	for name := range raw {
		base := "llm.profiles." + name + "."
		c.Profiles[name] = LLMProfile{
			SystemTemplate: viper.GetString(base + "system_template"),
			UserTemplate:   viper.GetString(base + "user_template"),
			ResponseFormat: viper.GetString(base + "response_format"),
		}
	}
	return c
}

func readObservabilityConfig() ObservabilityConfig {
	return ObservabilityConfig{
		LogLevel:    viper.GetString("observability.log_level"),
		MetricsAddr: viper.GetString("observability.metrics_addr"),
		Audit: AuditConfig{
			Enabled:       viper.GetBool("observability.audit.enabled"),
			Path:          viper.GetString("observability.audit.path"),
			RevealMatches: viper.GetBool("observability.audit.reveal_matches"),
		},
	}
}

func readTailscaleConfig() TailscaleConfig {
	return TailscaleConfig{
		Enabled:    viper.GetBool("tailscale.enabled"),
		Hostname:   viper.GetString("tailscale.hostname"),
		StateDir:   viper.GetString("tailscale.state_dir"),
		AuthKey:    viper.GetString("tailscale.auth_key"),
		ControlURL: viper.GetString("tailscale.control_url"),
		Ephemeral:  viper.GetBool("tailscale.ephemeral"),
		ListenOnly: viper.GetBool("tailscale.listen_only"),
	}
}

func readFingerprintConfig() FingerprintConfig {
	return FingerprintConfig{
		Key:     []byte(strings.TrimSpace(viper.GetString("fingerprint.key"))),
		Version: viper.GetString("fingerprint.version"),
	}
}

func readLogConfig() LogConfig {
	levelStr := viper.GetString("log.level")
	level, err := zerolog.ParseLevel(levelStr)
	if err != nil {
		level = zerolog.InfoLevel
	}

	formatOpt := viper.GetString("log.format")
	format := TextLogFormat
	switch formatOpt {
	case JSONLogFormat:
		format = JSONLogFormat
	case TextLogFormat, "":
		format = TextLogFormat
	default:
		log.Error().Msgf("Could not parse log format: %s. Valid choices are 'json' or 'text'", formatOpt)
	}

	return LogConfig{
		Format:     format,
		Level:      level,
		WithCaller: viper.GetBool("log.with_caller"),
	}
}

// validateConfig checks required fields and enabled-detector preconditions.
// It is intentionally strict: an enabled subprocess detector whose binary
// cannot be resolved on $PATH (or at the configured absolute path) is a
// configuration error, since the running service would fail to scan.
func validateConfig(cfg *Config) error {
	var errs []string

	if cfg.Server.Listen == "" {
		errs = append(errs, "server.listen is required")
	}
	if cfg.Server.Tree.Dir != "" {
		if cfg.Server.Tree.MaxFiles < 1 {
			errs = append(errs, "server.tree.max_files must be >= 1")
		}
		if cfg.Server.Tree.MaxInflight < 1 {
			errs = append(errs, "server.tree.max_inflight must be >= 1")
		}
		if cfg.Server.Tree.DetectTimeout <= 0 {
			errs = append(errs, "server.tree.detect_timeout must be > 0")
		}
	}
	if s := cfg.Server.Sweeps; s.Enabled {
		if strings.TrimSpace(s.Dir) == "" {
			errs = append(errs, "server.sweeps.dir is required when sweeps are enabled")
		}
		for _, c := range []struct {
			name string
			ok   bool
		}{
			{"server.sweeps.max_bundle_bytes must be > 0", s.MaxBundleBytes > 0},
			{"server.sweeps.max_object_bytes must be > 0", s.MaxObjectBytes > 0},
			{"server.sweeps.min_free_bytes must be >= 0", s.MinFreeBytes >= 0},
			{"server.sweeps.max_running must be >= 1", s.MaxRunning >= 1},
			{"server.sweeps.queue_max must be >= 0", s.QueueMax >= 0},
			{"server.sweeps.max_commits must be >= 1", s.MaxCommits >= 1},
			{"server.sweeps.max_commit_diff_bytes must be > 0", s.MaxCommitDiffBytes > 0},
			{"server.sweeps.max_findings must be >= 1", s.MaxFindings >= 1},
			{"server.sweeps.max_prompt_tokens must be >= 1", s.MaxPromptTokens >= 1},
			{"server.sweeps.detect_timeout must be > 0", s.DetectTimeout > 0},
			{"server.sweeps.llm_outage_max must be > 0", s.LLMOutageMax > 0},
			{"server.sweeps.upload_timeout must be > 0", s.UploadTimeout > 0},
			{"server.sweeps.max_runtime must be > 0", s.MaxRuntime > 0},
			{"server.sweeps.result_grace must be > 0", s.ResultGrace > 0},
			{"server.sweeps.result_ttl must be > 0", s.ResultTTL > 0},
		} {
			if !c.ok {
				errs = append(errs, c.name)
			}
		}
	}
	if cfg.LLM.Endpoint == "" {
		errs = append(errs, "llm.endpoint is required")
	}
	if cfg.LLM.Model == "" {
		errs = append(errs, "llm.model is required")
	}
	if cfg.LLM.MaxInflight < 1 {
		errs = append(errs, "llm.max_inflight must be >= 1")
	}
	if cfg.LLM.QueueMax < 0 {
		errs = append(errs, "llm.queue_max must be >= 0")
	}
	if b := cfg.LLM.ThinkingTokenBudget; b < 0 {
		errs = append(errs, "llm.thinking_token_budget must be >= 0")
	} else if out := cfg.LLM.ContextBudget.OutputTokens; b > 0 && out > 0 && b >= out {
		errs = append(errs, fmt.Sprintf("llm.thinking_token_budget (%d) must be below context_budget.output_tokens (%d), or the answer has no room", b, out))
	}
	if cfg.LLM.DeepScan.Enabled {
		p, ok := cfg.LLM.Profiles[cfg.LLM.DeepScan.Profile]
		switch {
		case !ok:
			errs = append(errs, fmt.Sprintf("llm.deep_scan.profile: %q is not configured under llm.profiles", cfg.LLM.DeepScan.Profile))
		case p.SystemTemplate == "" || p.UserTemplate == "":
			errs = append(errs, fmt.Sprintf("llm.profiles.%s: system_template and user_template are required for deep scan", cfg.LLM.DeepScan.Profile))
		}
		if r := cfg.LLM.DeepScan.SampleRate; r <= 0 || r > 1 {
			errs = append(errs, fmt.Sprintf("llm.deep_scan.sample_rate must be in (0, 1], got %v", r))
		}
	}

	errs = append(errs, validateClients(cfg.Server)...)

	if n := len(cfg.Fingerprint.Key); n > 0 {
		if n < MinFingerprintKeyBytes {
			errs = append(errs, fmt.Sprintf("fingerprint.key must be at least %d bytes, got %d", MinFingerprintKeyBytes, n))
		}
		if cfg.Fingerprint.Version == "" {
			errs = append(errs, "fingerprint.version is required when fingerprint.key is set")
		} else if !fingerprintVersionRE.MatchString(cfg.Fingerprint.Version) {
			errs = append(errs, fmt.Sprintf("fingerprint.version %q must match %s", cfg.Fingerprint.Version, fingerprintVersionRE))
		}
	}

	for _, name := range cfg.Detectors.Enabled {
		switch name {
		case "gitleaks":
			// in-process library; nothing to check on disk
		case "trufflehog":
			if err := checkBinary(cfg.Detectors.Trufflehog.Binary); err != nil {
				errs = append(errs, fmt.Sprintf("detectors.trufflehog.binary: %v", err))
			}
			if p := cfg.Detectors.Trufflehog.ExcludePaths; p != "" {
				if _, err := os.Stat(p); err != nil {
					errs = append(errs, fmt.Sprintf("detectors.trufflehog.exclude_paths: %v", err))
				}
			}
		case "kingfisher":
			if err := checkBinary(cfg.Detectors.Kingfisher.Binary); err != nil {
				errs = append(errs, fmt.Sprintf("detectors.kingfisher.binary: %v", err))
			}
			if d := cfg.Detectors.Kingfisher.TmpDir; d == "" {
				errs = append(errs, "detectors.kingfisher.tmp_dir is required: kingfisher copies stdin to a temporary file")
			} else if err := tree.VerifyTmpfs(d); err != nil {
				errs = append(errs, fmt.Sprintf("detectors.kingfisher.tmp_dir: %v", err))
			}
		default:
			errs = append(errs, fmt.Sprintf("detectors.enabled: unknown detector %q", name))
		}
	}

	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// ValidateAuthKeyNotInFile rejects YAML files that embed
// `tailscale.auth_key`, `fingerprint.key` or a client token as a
// literal value. All must come from the environment
// (ATALAIA_TAILSCALE_AUTH_KEY, ATALAIA_FINGERPRINT_KEY,
// ATALAIA_CLIENT_<NAME>_TOKEN) only: keys in config files leak into
// version control and backups.
// path may be empty (no file) in which case this is a no-op.
func ValidateAuthKeyNotInFile(path string) error {
	if path == "" {
		return nil
	}
	body, err := os.ReadFile(path)
	if err != nil {
		// Loading the file is the caller's job; only check when readable.
		return nil
	}
	var shape struct {
		Server struct {
			Clients []map[string]any `yaml:"clients"`
		} `yaml:"server"`
		Tailscale struct {
			AuthKey string `yaml:"auth_key"`
		} `yaml:"tailscale"`
		Fingerprint struct {
			Key string `yaml:"key"`
		} `yaml:"fingerprint"`
	}
	if err := yaml.Unmarshal(body, &shape); err != nil {
		// A file this check can't read must not skip it. A type error
		// quotes the offending value, which may be a secret, so it gets
		// a fixed message; a syntax error names only the line and what
		// the parser expected.
		var typeErr *yaml.TypeError
		if errors.As(err, &typeErr) {
			return fmt.Errorf("%q: server.clients, tailscale and fingerprint must be maps, and server.clients a list of maps; could not check them for secrets", path)
		}
		return fmt.Errorf("%q: could not parse the config file: %w", path, err)
	}
	if strings.TrimSpace(shape.Tailscale.AuthKey) != "" {
		return fmt.Errorf("tailscale.auth_key must come from the environment (ATALAIA_TAILSCALE_AUTH_KEY); not from %q", path)
	}
	if strings.TrimSpace(shape.Fingerprint.Key) != "" {
		return fmt.Errorf("fingerprint.key must come from the environment (ATALAIA_FINGERPRINT_KEY); not from %q", path)
	}
	// A client has a name and a capability in the file, nothing else:
	// any other key, whatever its spelling, may be a token.
	// Neither the key nor an invalid name is printed: either may be a
	// pasted token.
	for i, c := range shape.Server.Clients {
		for key := range c {
			if key != "name" && key != "fingerprints" && key != "sweeps" {
				return fmt.Errorf("server.clients[%d]: unexpected key; a client takes only name, fingerprints and sweeps, and its token comes from the environment (%s), not from %q", i, clientTokenEnvFor(c["name"]), path)
			}
		}
	}
	return nil
}

// clientTokenEnvFor names a client's token variable from a raw YAML
// name, or the pattern when the name is not a valid one and so may be
// anything, a pasted token included.
func clientTokenEnvFor(name any) string {
	if n, ok := name.(string); ok && validClientName(n) {
		return ClientTokenEnv(n)
	}
	return "ATALAIA_CLIENT_<NAME>_TOKEN"
}

// validateClients refuses bad or duplicate names, missing tokens and a
// token shared by two callers, which would make the caller's name, and
// with it the fingerprint capability, ambiguous. Errors never print a
// token, nor a name that failed validation.
func validateClients(s ServerConfig) []string {
	var errs []string
	names := map[string]bool{}
	byToken := map[string]string{}
	if s.AuthToken != "" {
		byToken[s.AuthToken] = "server.auth_token"
	}
	for i, c := range s.Clients {
		switch {
		case !validClientName(c.Name):
			// Not printed: an invalid name may be a pasted token.
			errs = append(errs, fmt.Sprintf("server.clients[%d]: name must match %s and be at most %d characters", i, clientNameRE, MaxClientNameLen))
			continue
		case c.Name == LegacyClientName:
			errs = append(errs, fmt.Sprintf("server.clients: name %q is reserved for server.auth_token", c.Name))
			continue
		case names[c.Name]:
			errs = append(errs, fmt.Sprintf("server.clients: duplicate name %q", c.Name))
			continue
		}
		names[c.Name] = true
		if c.Token == "" {
			errs = append(errs, fmt.Sprintf("server.clients: %s is empty or unset for client %q", ClientTokenEnv(c.Name), c.Name))
			continue
		}
		if len(c.Token) < MinClientTokenBytes {
			errs = append(errs, fmt.Sprintf("server.clients: %s must be at least %d bytes, got %d", ClientTokenEnv(c.Name), MinClientTokenBytes, len(c.Token)))
			continue
		}
		if other, ok := byToken[c.Token]; ok {
			errs = append(errs, fmt.Sprintf("server.clients: client %q has the same token as %s", c.Name, other))
			continue
		}
		byToken[c.Token] = fmt.Sprintf("client %q", c.Name)
	}
	return errs
}

func checkBinary(path string) error {
	if path == "" {
		return errors.New("binary path is empty")
	}
	if _, err := exec.LookPath(path); err != nil {
		return fmt.Errorf("not found on PATH or at %q: %w", path, err)
	}
	return nil
}
