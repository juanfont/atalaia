# History Sweep Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let a portal upload a git bundle and get back one adjudicated verdict per secret ever committed, with the commit that introduced it and whether it is still in `HEAD`.

**Architecture:** `internal/history` indexes the bundle's packfile into go-git filesystem object storage, walks commits oldest first, and builds per-commit unified diffs in memory. `internal/sweeps` runs those diffs through the existing detectors in batches, de-duplicates by value across history, finds each value's introducing commit, and adjudicates through a new idle-only path in `internal/llm`. `internal/api` exposes it as background jobs (`/sweeps`).

**Tech Stack:** Go, `github.com/go-git/go-git/v5` (Apache-2.0; already an indirect dependency at v5.19.4, becomes direct), existing detectors and `llm.Adjudicator`, gorilla/mux, Prometheus, `golang.org/x/sys/unix`.

**Spec:** `docs/superpowers/specs/2026-12-09-history-sweep-design.md`

## Global Constraints

- trufflehog stays a subprocess. No detector runs in git mode on the sweep directory; atalaia never executes `git`.
- No raw value in any response or non-audit log. Responses carry `match_preview` and, for clients with `fingerprints: true`, `fingerprint`.
- The job directory is mode 0700, holds no `config`, `HEAD` file, hooks or working tree, and is removed when the job ends in any state.
- `/check` and `/scan/tree` always get the model before a sweep. A sweep holds the LLM slot for one call at a time.
- Sweeps are off unless `server.sweeps.enabled: true`. Only clients with `sweeps: true` may use them; a job is visible only to its creator.
- Config keys and proposed defaults, verbatim from the spec: `dir: /var/lib/atalaia/sweeps`, `max_bundle_bytes: 4GiB`, `min_free_bytes: 10GiB`, `max_running: 1`, `queue_max: 2`, `max_commits: 50000`, `max_commit_diff_bytes: 1MiB`, `max_findings: 2000`, `detect_timeout: 60s`, `max_prompt_tokens: 8000`, `llm_outage_max: 30m`, `max_runtime: 24h`, `result_grace: 10m`, `result_ttl: 24h`. Task 3 may change sizes.
- Writing style for docs and messages: per AGENTS.md (short sentences, no dashes).

## Review Focus

1. **A client config with `sweeps: true` is refused at startup** by `ValidateAuthKeyNotInFile`, which today allows only `name` and `fingerprints`. Expect it to load. Test in Task 7.
2. **A secret added then deleted in a later commit** must still be reported, with `in_head: false`. Test in Task 6.
3. **The same file changed in two commits of one detector batch** must map each finding to its own commit and line, not the first commit's. Test in Task 4.
4. **A crash mid-job leaves a directory behind.** The next start must remove it before accepting uploads. Test in Task 8.
5. **A client polls another client's job ID.** Expect 404, the same as an unknown ID, never 403. Test in Task 9.

---

## File Structure

- `internal/history/bundle.go`: bundle header parsing, packfile indexing into a storer. No HTTP, no detectors.
- `internal/history/walk.go`: ordered commit list, per-commit diff with `<sha>/` path prefixes.
- `internal/history/head.go`: substring search over the `HEAD` tree.
- `internal/sweeps/detect.go`: batching, path mapping, cross-history de-duplication, introducing-commit search.
- `internal/sweeps/sweep.go`: `Run`, the whole sweep over one opened repository, producing findings plus stats.
- `internal/sweeps/jobs.go`: job manager, queue, lifetimes, cancellation.
- `internal/sweeps/dir.go`: sweep directory checks, startup wipe, free space.
- `internal/llm/semaphore.go`, `internal/llm/sweep.go`: idle tier and `AdjudicateSweep`.
- `internal/api/sweeps.go`: handlers. `apitypes/sweeps.go`: wire types.
- `internal/types/config.go`: `SweepsConfig`, `ClientConfig.Sweeps`.

---

### Task 1: Read a bundle into filesystem object storage

**Files:**
- Create: `internal/history/bundle.go`, `internal/history/bundle_test.go`, `internal/history/testutil_test.go`
- Modify: `go.mod` (go-git direct)

**Interfaces:**
- Produces:
  - `type Ref struct { Name string; Hash plumbing.Hash }`
  - `type Header struct { Refs []Ref; Head plumbing.Hash /* zero if no HEAD line */ }`
  - `func ReadHeader(r *bufio.Reader) (Header, error)`: accepts `# v2 git bundle` and `# v3 git bundle` (v3 capability lines `@...` are skipped). Returns `ErrPartialBundle` on any `-` prerequisite line, `ErrNotBundle` on a bad signature.
  - `type Repo struct { Storer storer.EncodedObjectStorer; Header Header; Tips []plumbing.Hash /* refs peeled to commits */; SkippedRefs int }`
  - `func Open(bundlePath, dir string) (*Repo, error)`: reads the header, indexes the packfile into `filesystem.NewStorage(osfs.New(dir), cache.NewObjectLRUDefault())` with `packfile.UpdateObjectStorage`, peels annotated tags, counts refs to trees or blobs in `SkippedRefs`. Returns `ErrNoCommits` if no ref peels to a commit.
- Test helper (`testutil_test.go`, reused by later tasks): `func makeBundle(t *testing.T, steps []commitStep) (bundlePath string)` builds a repo with the system `git` in `t.TempDir()` and runs `git bundle create --all`. `type commitStep struct { Branch string; Files map[string]string /* "" deletes */; Msg string; Tag string }`. Tests skip if `git` is not on PATH.

- [ ] **Step 1: Write failing tests** `TestReadHeader_V2`, `TestReadHeader_PartialRefused` (header with `-<sha> msg` line → `errors.Is(err, ErrPartialBundle)`), `TestReadHeader_NotBundle`, `TestOpen_PeelsTagsSkipsTrees` (bundle with an annotated tag and a ref to a tree made with `git update-ref refs/x $(git rev-parse HEAD^{tree})`; expect `len(Tips)==1`, `SkippedRefs==1`), `TestOpen_WritesNoGitMetadata` (after `Open`, `dir` contains no `config`, `HEAD` or `hooks`).
- [ ] **Step 2:** `go test ./internal/history -run 'ReadHeader|Open'` fails (undefined).
- [ ] **Step 3:** Implement `ReadHeader`, `Open`. `go get github.com/go-git/go-git/v5@v5.19.4`.
- [ ] **Step 4:** Tests pass; `go vet ./internal/history`.
- [ ] **Step 5:** Commit `feat(history): read git bundles into object storage`.

### Task 2: Walk commits and build commit diffs

**Files:**
- Create: `internal/history/walk.go`, `internal/history/walk_test.go`

**Interfaces:**
- Consumes: `Repo` (Task 1).
- Produces:
  - `type Commit struct { Hash plumbing.Hash; When time.Time /* committer */; Merge bool }`
  - `func (r *Repo) Commits(max int) ([]Commit, error)`: every commit reachable from `r.Tips`, each once, oldest first: topological (parents before children), committer time then hash breaking ties. Returns `ErrTooManyCommits` past `max`.
  - `func (r *Repo) Diff(c Commit, maxBytes int) (diff []byte, skipped bool, err error)`: unified diff against first parent (root: empty tree), 3 context lines, binary files omitted, every path written as `<full sha>/<path>` in `diff --git`, `---` and `+++` lines. `skipped` true and `diff` nil when the encoded diff exceeds `maxBytes`.
  - `func SplitPath(p string) (commit string, path string, ok bool)`: inverse of the prefix.

- [ ] **Step 1: Write failing tests:**
  - `TestCommits_OldestFirstAcrossBranches`: main gets c1, c2; branch `feat` from c1 gets f1; merge into main. Expect c1 first, every commit once, each parent before its child, len 5.
  - `TestCommits_Cap`: 3 commits, `max=2` → `ErrTooManyCommits`.
  - `TestDiff_PrefixesPaths`: `+++ b/<sha>/a.txt` present; `detector.WalkDiff(diff)` yields a block whose path `SplitPath` maps back to `(sha, "a.txt")`.
  - `TestDiff_RootCommitAgainstEmptyTree`: root diff adds every line.
  - `TestDiff_SkipsOversized`: 2 KiB file, `maxBytes=1024` → `skipped==true`.
  - `TestDiff_MergeAgainstFirstParent`: a line added only in a conflict resolution appears in the merge's diff.
- [ ] **Step 2:** Tests fail.
- [ ] **Step 3:** Implement with `object.Commit.Patch` against the first parent's commit (root: `object.Tree{}` vs commit tree) and `diff.NewUnifiedEncoder(w, 3)`; rewrite paths by encoding from a wrapper `diff.Patch` whose `FilePatch.Files()` return prefixed `diff.File`s, or by rewriting the three header line kinds. Detect binary with `FilePatch.IsBinary()`.
- [ ] **Step 4:** Tests pass.
- [ ] **Step 5:** Commit `feat(history): walk commits and build prefixed diffs`.

### Task 3: Measure real repositories and set defaults

**Files:**
- Create: `internal/history/measure_test.go` (build tag `measure`)
- Modify: `docs/superpowers/specs/2026-12-09-history-sweep-design.md` (Storage section, results table), proposed defaults if they change

**Interfaces:** Consumes `Open`, `Commits`, `Diff`.

- [ ] **Step 1:** Write `TestMeasure` (skips unless `MEASURE_BUNDLES` lists bundle paths). For each: bundle bytes, job-dir bytes after `Open`, `Open` seconds, commit count, total diff bytes, commits skipped at 1 MiB, walk seconds (all `Diff` calls), peak RSS from `/proc/self/status` `VmHWM`. Print one table row each.
- [ ] **Step 2:** Bundle three public repos with `git clone --mirror` then `git bundle create --all`, in the scratchpad, sequentially: `git/git`, `rails/rails`, `golang/go`. Run `MEASURE_BUNDLES=... go test -tags measure ./internal/history -run TestMeasure -v -timeout 2h`.
- [ ] **Step 3:** Record the table in the spec. Recompute: job-dir size factor, so `max_bundle_bytes` keeps `queue_max+max_running` bundles plus one indexed job under 25 GB of a 50 GB disk; and whether `max_commits: 50000` covers these repos. Update defaults in the spec only if the numbers require it, and report the numbers to the user.
- [ ] **Step 4:** Commit `docs: measured bundle sizes for history sweeps`.

### Task 4: Detection over history

**Files:**
- Create: `internal/sweeps/detect.go`, `internal/sweeps/detect_test.go`

**Interfaces:**
- Consumes: `history.Repo`, `Commit`, `Diff`, `SplitPath`; `detector.Run(ctx, diff, dets, sem, timeout) ([]Finding, map[string]error)`; `detector.Dedup`.
- Produces:
  - `type Located struct { Commit history.Commit; File string; Line int }`
  - `type Value struct { Match string; Detections []detector.Detection; AnyVerified bool; FirstFlag Located; Introduced Located }`
  - `type DetectStats struct { CommitsWalked, CommitsSkipped, Batches int; Unscanned []UnscannedCommit; DetectorErrors map[string]int }`; `type UnscannedCommit struct { Commit, Detector string }`
  - `func Detect(ctx context.Context, repo *history.Repo, commits []history.Commit, dets []detector.Detector, cfg DetectConfig) ([]*Value, DetectStats, error)`; `type DetectConfig struct { BatchBytes, MaxCommitDiffBytes int; Timeout time.Duration }`. `BatchBytes` default 4 MiB (builder's call per spec).

Algorithm:
1. Concatenate commit diffs in walk order into batches up to `BatchBytes` (a single diff larger than `BatchBytes` but under `MaxCommitDiffBytes` is its own batch). Run detectors on each batch with a private semaphore `make(chan struct{}, 1)`, never the `/check` one.
2. A detector error or timeout on a batch: re-run that detector on each commit of the batch alone. Commits still failing go to `Unscanned`.
3. Map each finding back with `SplitPath`. Within one commit apply `detector.Dedup`. Then merge findings on the same commit, file and line where one match contains the other into the longer match (union of detections).
4. Across history, key by match. Keep the earliest `FirstFlag` in walk order.
5. Second pass: for each commit in walk order up to the latest `FirstFlag`, including skipped commits (diffs built without the size cap), scan added lines for every unresolved value with `strings.Contains`; the first hit sets `Introduced` (commit, file, new-file line). Values with no hit keep `Introduced = FirstFlag`.

- [ ] **Step 1: Write failing tests** with a fake detector that flags any line containing `SECRET_` (returns the token as match, no file or line so the runner locates it):
  - `TestDetect_SameFileTwoCommitsOneBatch`: c1 adds `a.txt` line 1 `SECRET_A`; c2 adds line 2 `SECRET_B`. Both in one batch. Expect A at (c1, a.txt, 1), B at (c2, a.txt, 2).
  - `TestDetect_ReportedOncePerValue`: value added in c1, copied to `b.txt` in c2, present on another branch. One `Value`, `Introduced.Commit == c1`.
  - `TestDetect_IntroducedBeforeFirstFlag`: fake flags only when the line also contains `key=`. c1 adds `x SECRET_C`; c2 edits it to `key=SECRET_C`. `FirstFlag` c2, `Introduced` c1.
  - `TestDetect_SkippedCommitStillSearched`: c1 adds `SECRET_D` inside a 2 MiB file (skipped); c2 adds it to a small file. `CommitsSkipped==1`, `Introduced.Commit==c1`.
  - `TestDetect_URLAndPasswordMerge`: two fakes, one returns `postgres://u:pw123@db/x`, other `pw123`, same line. One `Value`, match is the URL, two detections.
  - `TestDetect_BatchFailureFallsBackPerCommit`: fake errors when input has more than one commit header, succeeds alone. No `Unscanned`, all values found.
- [ ] **Step 2:** Tests fail.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Tests pass; also `go test ./internal/detector`.
- [ ] **Step 5:** Commit `feat(sweeps): detect and de-duplicate across history`.

### Task 5: Idle LLM tier and sweep adjudication

**Files:**
- Modify: `internal/llm/semaphore.go`, `internal/llm/semaphore_test.go`
- Create: `internal/llm/sweep.go`, `internal/llm/sweep_test.go`

**Interfaces:**
- Produces:
  - `func (s *Semaphore) AcquireIdle(ctx context.Context) error`: blocks until a slot is free and no `Acquire` or `AcquireLow` waiter is queued; never counts against `queue_max`; returns `ctx.Err()` on cancel. Pair with `Release`.
  - `type SweepOptions struct { MaxPromptTokens int; Retries int /* 2 */; Backoff time.Duration /* 2s, doubling */ }`
  - `func (a *Adjudicator) AdjudicateSweep(ctx context.Context, diff []byte, deduped []detector.DedupedFinding, opt SweepOptions) (AdjudicateResult, []string /* finding IDs left unreviewed */, error)`: like `AdjudicateTree` but with `buildFileIndex(diff)`, `packBatches` input budget `min(cb.InputTokens, opt.MaxPromptTokens)`, and `AcquireIdle` per batch. A batch that fails after `Retries` is not an error: its findings go to the unreviewed list. Only `ctx` cancellation returns an error.

- [ ] **Step 1: Write failing tests:**
  - `TestAcquireIdle_YieldsToQueuedHighAndLow`: hold the only slot; queue an `AcquireIdle`, then an `Acquire` and an `AcquireLow`; release three times; order is high, low, idle.
  - `TestAcquireIdle_NotCountedInQueueMax`: `queueMax=1`, one idle waiter; an `Acquire` still queues (no `ErrQueueFull`).
  - `TestAdjudicateSweep_OneSlotPerCall`: fake client records whether the semaphore was held by anyone else between calls; three batches → three acquire/release pairs.
  - `TestAdjudicateSweep_PromptCap`: `MaxPromptTokens` small enough that two findings split into two calls.
  - `TestAdjudicateSweep_RetryThenUnreviewed`: client fails 3 times for batch 1 → its IDs returned as unreviewed, batch 2 verdicts kept, err nil.
- [ ] **Step 2:** Tests fail.
- [ ] **Step 3:** Implement. Idle waiters get their own list, served only when both other lists are empty.
- [ ] **Step 4:** `go test ./internal/llm` passes.
- [ ] **Step 5:** Commit `feat(llm): idle tier and sweep adjudication`.

### Task 6: Run a whole sweep

**Files:**
- Create: `internal/history/head.go`, `internal/history/head_test.go`, `internal/sweeps/sweep.go`, `internal/sweeps/sweep_test.go`

**Interfaces:**
- Consumes: Tasks 1, 2, 4, 5.
- Produces:
  - `func (r *Repo) HeadContains(values []string) (found map[string]bool, ok bool, err error)`: `ok` false when the bundle has no `HEAD`. Scans each blob of the `HEAD` tree once, skipping binary blobs.
  - `type Adjudicator interface { AdjudicateSweep(ctx, diff []byte, deduped []detector.DedupedFinding, opt llm.SweepOptions) (llm.AdjudicateResult, []string, error) }`
  - `type Finding struct { Value *Value; ID string /* detector.FindingID over Introduced */; Verdict string /* confirmed|dismissed|unreviewed */; Confidence float64; Reason string; InHead *bool }`
  - `type Stats struct { DetectStats; RefsUsed, RefsSkipped, Merges, Findings, Reviewed, Unreviewed, LLMCalls int; LLMTime time.Duration; Truncated, HeadMissing bool }`
  - `type Progress func(done, total, findings int)`
  - `type Config struct { MaxCommits, MaxCommitDiffBytes, MaxFindings, MaxPromptTokens int; DetectTimeout time.Duration }`
  - `func Run(ctx context.Context, repo *history.Repo, dets []detector.Detector, adj Adjudicator, cfg Config, progress Progress) ([]Finding, Stats, error)`

Steps inside `Run`: `Commits` → `Detect` → order values by `Introduced` walk position and keep the first `MaxFindings` (rest `unreviewed`, `Truncated`) → group by introducing commit → per group, rebuild that commit's diff (uncapped) with real paths (strip prefix) and call `AdjudicateSweep` with `DedupedFinding{File, Line, Match, Detections, AnyVerified}` → `HeadContains` over all values.

- [ ] **Step 1: Write failing tests** with the fake detector from Task 4 and a fake adjudicator that confirms everything and records calls:
  - `TestRun_DeletedSecretReportedNotInHead`: c1 adds `SECRET_E`, c2 deletes it. One finding, confirmed, `*InHead == false`, `ID` built from c1.
  - `TestRun_StillPresentInHead`: `*InHead == true`.
  - `TestRun_OneCallPerIntroducingCommit`: three values across two commits → two adjudicator calls, each diff containing only its commit's files with unprefixed paths.
  - `TestRun_MaxFindingsTruncates`: `MaxFindings=1`, two values → second `unreviewed`, `Truncated`.
  - `TestRun_NoHead`: bundle built from refs without HEAD → `InHead == nil`, `HeadMissing`.
  - `TestRun_ProgressReported`: last callback has `done == total`.
- [ ] **Step 2:** Tests fail.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Tests pass.
- [ ] **Step 5:** Commit `feat(sweeps): run a sweep end to end`.

### Task 7: Configuration

**Files:**
- Modify: `internal/types/config.go`, `internal/types/config_test.go`, `config.example.yaml`

**Interfaces:**
- Produces: `type SweepsConfig struct { Enabled bool; Dir string; MaxBundleBytes, MinFreeBytes int64; MaxRunning, QueueMax, MaxCommits, MaxCommitDiffBytes, MaxFindings, MaxPromptTokens int; DetectTimeout, LLMOutageMax, MaxRuntime, ResultGrace, ResultTTL time.Duration }` at `ServerConfig.Sweeps`; `ClientConfig.Sweeps bool` read from `sweeps` in `server.clients`.

- [ ] **Step 1: Write failing tests:**
  - `TestSweepsDefaults`: every default from Global Constraints (byte sizes parsed from `4GiB`, `10GiB`, `1MiB` strings).
  - `TestSweepsValidation`: with `enabled: true`, empty `dir`, `max_running: 0`, `queue_max: -1`, any zero duration, or `max_bundle_bytes < 1` each yield an error. With `enabled: false`, none.
  - `TestValidateAuthKeyNotInFile_AllowsSweeps`: client `{name: portal, fingerprints: true, sweeps: true}` passes; `{name: portal, token: x}` still refused.
  - `TestClientSweepsFlag`: parsed onto `ClientConfig.Sweeps`.
- [ ] **Step 2:** Tests fail.
- [ ] **Step 3:** Implement. Byte sizes accept integers or `KiB/MiB/GiB` suffixes. Update the secrets-check error text to "takes only name, fingerprints and sweeps". Add the `sweeps` block and client flag to `config.example.yaml`, commented out.
- [ ] **Step 4:** `go test ./internal/types` passes.
- [ ] **Step 5:** Commit `feat(config): history sweep settings and client flag`.

### Task 8: Sweep directory and job manager

**Files:**
- Create: `internal/sweeps/dir.go`, `internal/sweeps/dir_test.go`, `internal/sweeps/jobs.go`, `internal/sweeps/jobs_test.go`

**Interfaces:**
- Consumes: `types.SweepsConfig`, `Run`, `history.Open`.
- Produces:
  - `func PrepareDir(dir string) error`: exists, owned by the current uid, mode exactly 0700; then removes every entry inside.
  - `func FreeBytes(dir string) (int64, error)` (`unix.Statfs`, `Bavail*Bsize`).
  - `type Status string` with `Queued, Running, Done, Failed, Canceled`.
  - `type Job struct` with exported read-only snapshot `func (j *Job) Snapshot() JobView`; `type JobView struct { ID, Client string; Status Status; Err string; Done, Total, Findings int; Results []Finding; Stats Stats }`.
  - `type Manager struct`; `func NewManager(cfg types.SweepsConfig, run RunFunc, now func() time.Time) *Manager`; `type RunFunc func(ctx context.Context, repo *history.Repo, progress Progress) ([]Finding, Stats, error)`.
  - `func (m *Manager) Submit(client string, body io.Reader) (JobView, error)`: checks `FreeBytes >= 2*MaxBundleBytes + MinFreeBytes` (else `ErrNoSpace`), checks queue (else `ErrQueueFull`), creates `<dir>/<32 hex random>` 0700, streams the body to `bundle` capped at `MaxBundleBytes` (else `ErrTooLarge`), validates with `history.ReadHeader` (errors pass through). Any error removes the job dir.
  - `func (m *Manager) Get(client, id string) (JobView, bool)`: false for unknown IDs and other clients' jobs. The first `Get` of a finished job starts its `ResultGrace`.
  - `func (m *Manager) Delete(client, id string) bool`: cancels a running job or discards any other.
  - `func (m *Manager) Start(ctx context.Context)`: runs workers (`MaxRunning`) and a reaper (every minute; drops finished jobs past grace or `ResultTTL`; fails running jobs past `MaxRuntime` with error `max_runtime exceeded`).
  - Worker: `history.Open(bundle, dir/objects)`, delete `bundle`, `run(...)`, then always `os.RemoveAll(jobDir)`.
  - LLM outage: `RunFunc` is wrapped so the job fails with `llm unreachable for llm_outage_max` when the readiness callback (`func() bool`, passed in `NewManager` options) stays false that long. Builder chooses the polling mechanism.

- [ ] **Step 1: Write failing tests** with a fake `RunFunc` and fake clock:
  - `TestPrepareDir_WipesOrphans`: leftover `abc/bundle` is removed. `TestPrepareDir_RejectsLooseMode`: 0755 → error.
  - `TestSubmit_TooLarge` (`ErrTooLarge`, job dir gone), `TestSubmit_QueueFull`, `TestSubmit_NotBundle`, `TestSubmit_PartialBundle`.
  - `TestJob_DirRemovedOnEveryOutcome`: done, failed, canceled each leave `dir` empty.
  - `TestGet_OtherClientNotFound`.
  - `TestReaper_GraceAndTTL`: fetched job gone after `ResultGrace`; unfetched job gone after `ResultTTL`.
  - `TestReaper_MaxRuntime`: running job past `MaxRuntime` ends `Failed`, context canceled.
  - `TestRunning_RespectsMaxRunning`: two submits, `MaxRunning=1`: second stays `Queued` until the first finishes.
- [ ] **Step 2:** Tests fail.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `go test -race ./internal/sweeps` passes.
- [ ] **Step 5:** Commit `feat(sweeps): job manager and sweep directory`.

### Task 9: HTTP API, wiring and observability

**Files:**
- Create: `apitypes/sweeps.go`, `internal/api/sweeps.go`, `internal/api/sweeps_test.go`
- Modify: `internal/api/app.go` (Deps gets `Sweeps *sweeps.Manager`; routes), `internal/api/auth.go` (`client.sweeps`), `app.go` (build manager when enabled, `PrepareDir` at startup, `Start` with server context), `internal/metrics/metrics.go`

**Interfaces:**
- Produces wire types:
  - `apitypes.SweepVerdict`: embeds `Verdict` plus `Commit string \`json:"commit"\``, `CommittedAt time.Time \`json:"committed_at"\``, `InHead *bool \`json:"in_head,omitempty"\``.
  - `apitypes.SweepResponse { SweepID, Status, Error string; Progress SweepProgress; Verdicts []SweepVerdict \`json:"verdicts,omitempty"\`; Stats *SweepStats }`, `SweepProgress { CommitsTotal, CommitsDone, Findings int }`, `SweepStats` mirroring `sweeps.Stats` (unscanned commits as `{commit, detector}`, LLM time in ms).
- Routes, all behind `bearerAuth` plus a check that `client.sweeps` is true (403 otherwise), registered only when sweeps are enabled:
  - `POST /sweeps`: `Content-Type: application/x-git-bundle` (else 415). 202 with `SweepResponse{SweepID, Status: "queued"}`. `ErrTooLarge` 413, header errors 400, `ErrQueueFull` and `ErrNoSpace` 503.
  - `GET /sweeps/{id}`: 200 or 404.
  - `DELETE /sweeps/{id}`: 204 or 404.
- Verdict mapping reuses the `/check` path: `match_preview` via `internal/redact`, `fingerprint.Of` only when the client has fingerprints, `status` `unreviewed` for unreviewed findings.
- Metrics: `atalaia_sweeps_total{status}`, `atalaia_sweeps_queued`, `atalaia_sweeps_running`, `atalaia_sweep_commits_total`, `atalaia_sweep_llm_seconds_total`.
- Logs: one line at start and one at end per job (client, id, bundle bytes, commits, refs, findings, verdict counts, durations). No matches. Audit: when enabled, one record per job through the existing writer, same redaction rules.

- [ ] **Step 1: Write failing tests** with a fake `RunFunc` returning one confirmed finding (match `pw-very-secret-1`):
  - `TestSweeps_RequiresSweepsClient`: client without `sweeps` → 403.
  - `TestSweeps_RoundTrip`: POST a real small bundle (helper from Task 1, copied as a fixture builder in the api test) → 202; poll until `done`; verdict has `commit`, `committed_at`, `in_head`, `match_preview`; response body does not contain `pw-very-secret-1`.
  - `TestSweeps_OtherClient404`.
  - `TestSweeps_FingerprintOnlyWhenAllowed`.
  - `TestSweeps_WrongContentType415`, `TestSweeps_TooLarge413`.
  - `TestSweeps_DisabledNoRoutes`: sweeps off → 404 (route absent).
  - `TestSweeps_DeleteCancels`.
- [ ] **Step 2:** Tests fail.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `go test ./...`, `go vet ./...`, `gofmt -l .` clean.
- [ ] **Step 5:** Commit `feat(api): /sweeps endpoints`.

### Task 10: End-to-end test with real detectors

**Files:**
- Create: `internal/integration/sweep_test.go` (build tag `integration`)

**Interfaces:** Consumes the whole stack; LLM is the existing fake OpenAI server used by other integration tests.

- [ ] **Step 1:** Write `TestSweep_RealDetectors`: build a repo with a runtime-generated PEM private key (reuse `generateTestPEM` pattern; no credential-shaped literals in the repo) added in c1, moved to another file in c2, deleted in c3, plus a generated `postgres://user:<random>@db.internal/app` URL left in `HEAD`. Run gitleaks, trufflehog and kingfisher when installed. Expect exactly two findings: the key at c1 with `in_head: false`, the URL at its commit with `in_head: true`.
- [ ] **Step 2:** `go test -tags integration ./internal/integration -run TestSweep_RealDetectors -v` passes.
- [ ] **Step 3:** Commit `test(integration): history sweep with real detectors`.

### Task 11: Documentation

**Files:**
- Modify: `docs/api.md`, `docs/deployment.md`, `README.md`, `AGENTS.md`, `CHANGELOG.md` (`[Unreleased]`)

- [ ] **Step 1:** `docs/api.md`: the three endpoints, request and response examples, status codes, polling guidance (poll every 30 s, resubmit on 404 after a restart), and that results are kept until fetched plus 10 min or 24 h.
- [ ] **Step 2:** `docs/deployment.md`: "History sweeps" section. Dedicated disk, the throwaway encrypted volume, exactly:
  - `/etc/crypttab`: `atalaia-sweeps /dev/disk/by-id/<disk> /dev/urandom plain,cipher=aes-xts-plain64,size=256,tmp=ext4`
  - `/etc/fstab`: `/dev/mapper/atalaia-sweeps /var/lib/atalaia/sweeps ext4 defaults,nodev,nosuid,noexec 0 2`
  - a `tmpfiles.d` or `ExecStartPre` that sets owner atalaia and mode 0700 after mount;
  - unit drop-in: `RequiresMountsFor=/var/lib/atalaia/sweeps`, `ReadWritePaths=/var/lib/atalaia/sweeps`;
  - portal client config with `sweeps: true` and `fingerprints: true`;
  - the portal command `git bundle create - --all | curl --data-binary @- -H 'Content-Type: application/x-git-bundle' ...`.
  Verify the crypttab line on a scratch VM or loop device before writing it as exact, and say in the doc what was verified.
- [ ] **Step 3:** README feature list, AGENTS.md request lifecycle gains a short `/sweeps` paragraph and the disk exception to statelessness, CHANGELOG entry.
- [ ] **Step 4:** Commit `docs: history sweeps`.
