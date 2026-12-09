# History sweep design

Date: 2026-12-09. Status: approved.

## Intent

`/check` sees each push as it happens. It never looks back. A repository
that existed before atalaia, or a secret an older rule set or model
missed, stays in history unreported.

A history sweep scans every commit of a repository once and reports
each credential it finds. Sweeps run when a repository is first brought
under atalaia, then again from time to time, so better rules and models
reach old history. Results go to a portal. The portal stores them, shows
them per repository, and tracks which are new and which were handled.

## Goals

- Scan all reachable history of a repository, every branch and tag,
  with the same detectors and the same model review as `/check`.
- Report each secret once, at the commit that introduced it.
- Say whether the secret is still in the current version of the default
  branch or exists only in history. The fix differs: delete the line, or
  rotate and rewrite history.
- Give each verdict its keyed fingerprint, so the portal can match it
  against earlier sweeps and against `/check` results.
- Never delay a push check. Sweeps use the model only when nothing else
  wants it.

## Non-goals

- Deep read (`llm.deep_scan`) on history. Too costly per commit. A later
  extension, if ever.
- Incremental sweeps ("only commits since the last sweep"). The point of
  a repeat sweep is to rerun old history under new rules.
- Atalaia remembering past sweeps. The portal owns that state.
- The `atalaia scan-history <path>` CLI. The core is shaped so the CLI
  can reuse it later, but it is not built here.
- Author names or emails in results. The portal can look a commit up.

## Anti-goals

These would make the feature a failure even if it worked:

- A sweep slows `/check` or makes it time out.
- Atalaia fetches repositories itself, holds Git credentials, or makes
  any outbound connection other than to the LLM.
- An uploaded repository becomes a real `.git` directory or a checkout
  on the host.
- Repository data on disk outlives its job, or is readable by anyone
  but the atalaia user.
- A raw secret value appears in a response or a non-audit log.
- The model judges the same value hundreds of times because it appears
  in hundreds of commits.

## Constraints

- Atalaia is stateless. A sweep job lives in memory, and a restart loses
  it. The portal resubmits.
- Repositories are too big to hold in memory, so a sweep's repository
  data goes to disk (Juan, 2026-12-09). This is the one exception to
  "never persists", and it is scoped to the life of one job.
- Production vLLM serves one sequence at a time
  (`--max-num-seqs 1`, `llm.max_inflight: 1`).
- The container is distroless with no `git` binary.
- trufflehog is AGPL. It stays a subprocess.
- Callers authenticate as named clients (`server.clients`). Fingerprints
  are opt-in per client.

## Approaches considered

**How a sweep reads history**

- **A. Atalaia walks history itself (chosen).** `go-git` indexes the
  bundle's packfile into object storage on disk (see Storage). Atalaia walks the commits,
  builds each commit's diff, and runs those diffs through the existing
  `/check` pipeline. It reuses the evaluated pipeline, including the
  location fixes in v0.10.2 and v0.10.3. First appearance is easy to
  decide because atalaia controls the order. It needs no `git` binary,
  and the upload never becomes a working repository. Costs: subprocess
  detectors run once per batch of commits, not once per repository, and
  the packfile goes to disk.
- **B. Clone the bundle and use each tool's history mode.** Needs `git`
  in the image and the repository on disk or a large tmpfs. Each tool
  reports locations and duplicates its own way. Rejected.
- **C. kingfisher alone, with its built-in git.** One detector, weaker
  on the corpus than gitleaks plus trufflehog. Rejected.

**How results get back**

- **Background job (chosen).** The upload returns a job ID at once. The
  portal polls for status and results.
- **One long request.** A large history takes hours with one model
  sequence. Proxies and timeouts break it. Rejected.
- **Atalaia posts results to the portal.** A new outbound connection.
  Rejected.

Juan picked A with background jobs on 2026-12-09.

## Design

### Input

The portal creates the bundle with `git bundle create <file> --all` and
uploads it. A bundle is a text header listing refs, then a packfile. It
carries no config, hooks, or alternates.

Spike result (2026-12-09): `go-git` v5.19 reads a bundle with
`packfile.UpdateObjectStorage`, after skipping the header. Into memory
storage, atalaia's own history (150 commits, 1.9 MB bundle) loaded and
walked with diffs in 0.4 s and 49 MB RSS. Production uses filesystem
storage instead (see Storage); the spike's memory figure is only a
reference point.

Refs may point at trees or blobs, not only commits (atalaia's own repo
has one). Annotated tags are peeled to their commit. Refs that resolve
to anything other than a commit are skipped and counted.

A bundle with prerequisite lines (a partial bundle, lines starting with
`-`) is refused: its history is incomplete.

### API

All endpoints require a client whose config has `sweeps: true`. A job
is visible only to the client that created it.

`POST /sweeps`, body `application/x-git-bundle`:

- `202 {"sweep_id": "...", "status": "queued"}`.
- `413` past `server.sweeps.max_bundle_bytes`.
- `400` for an invalid bundle, a partial bundle, or no commit refs.
- `503` when the job queue is full.

`GET /sweeps/{id}`:

```json
{
  "sweep_id": "...",
  "status": "queued | running | done | failed | canceled",
  "progress": {"commits_total": 0, "commits_done": 0, "findings": 0},
  "error": "...",
  "verdicts": [ ... ],
  "stats": { ... }
}
```

`verdicts` is present only when `status` is `done`. Each entry is the
`/check` `Verdict` (id, file, line, status, confidence, reason,
match_preview, fingerprint when the client has fingerprints) plus:

- `commit`: full SHA of the commit that introduced the value.
- `committed_at`: that commit's committer timestamp, RFC 3339.
- `in_head`: true when the value is in the tree of the bundle's `HEAD`
  (the default branch at bundle time). False means history only.

`stats` carries commit counts (walked, skipped as too large, merges),
ref counts (used, skipped), detector errors, model calls, LLM time, and
whether findings were truncated.

`DELETE /sweeps/{id}` cancels a running job or discards a finished one.

### Job lifecycle

1. The upload streams to a new job directory on disk under the size
   cap. The bundle header is parsed and validated in the request. On
   any error the directory is removed before responding.
2. The job is queued. At most `server.sweeps.max_running` jobs run
   (default 1); at most `server.sweeps.queue_max` wait (default 2).
   Together with the size cap, they bound disk use.
3. When the job starts, the packfile is indexed into object storage in
   the job directory. The uploaded bundle file is then deleted.
4. Walk (below), detect, adjudicate.
5. On finish, the job directory is deleted and everything except the
   result is released. Results are
   kept until fetched plus `result_grace` (default 10 min) or until
   `result_ttl` (default 24 h), whichever comes first. A job not fetched
   within `result_ttl` is dropped.
6. A restart loses all jobs. `GET` then returns 404, and the portal
   resubmits.

### Walk

- Collect every commit reachable from the used refs, de-duplicated.
- Order oldest first: topological, with committer time breaking ties.
  "Introduced" means the first commit in this order whose diff adds the
  value.
- Each commit's diff is taken against its first parent. A root commit
  diffs against the empty tree. Merge commits are walked against their
  first parent too, so a secret added only in a merge resolution is
  still seen. Content brought in from the second parent was already
  seen on its own branch.
- Binary files are skipped, as in `/check`.
- A commit whose diff exceeds `server.sweeps.max_commit_diff_bytes` is
  skipped and counted. Vendored dumps and generated files would
  otherwise dominate the run.
- `server.sweeps.max_commits` caps the walk. Past it the job fails with
  a clear error, rather than returning a silently partial answer.

### Detection

Commit diffs go through the existing detectors (`detector.BuildEnabled`)
in their diff (stdin) modes. Spawning trufflehog and kingfisher per
commit is too slow for large histories (kingfisher alone is about 0.6 s
a run with a warm cache), so commits are batched into one combined diff
per detector run, up to a byte budget. Findings are mapped back to their
commit and real file path. How to keep paths unambiguous when one file
changes in several commits of a batch is left to the builder. One
option is to rewrite each file header in the batch to
`<commit>/<path>` and strip the prefix afterward.

Detector timeouts are per batch, from `server.sweeps.detect_timeout`.

### De-duplication across history

The key is the raw value. It never leaves memory. Later appearances of
a value, whether in the same file, a moved file, or another branch, add
nothing.

"Introduced" is the first commit in walk order whose added lines contain
the value, not the first commit where a detector flagged it. They can
differ: gitleaks rules depend on nearby keywords and paths, so a value
may only be flagged after a later edit, and a commit skipped as too
large is never scanned. So after detection, each flagged value is
searched for as a plain substring in the added lines of every earlier
commit, skipped commits included. The earliest hit gives the reported
commit, file and line, and its diff is the context the model sees. This
is string search over diffs already being generated, cheap next to the
detectors. (Builder check, my call.)

One secret can surface as different strings: trufflehog reports a whole
connection URL, gitleaks only the password. When one finding's value
contains another's on the same line of the same commit, they are one
secret, keyed on the longer value, as in `/check`. (My call.)

### Adjudication

Each first-appearance finding is adjudicated with its own commit's diff
as context, through the same `Adjudicator` and prompts as `/check`.
Findings from the same commit go in one call when they fit the context
budget, exactly as `/check` does. Short-circuits (verified, known
sentinels) apply.

Model time is taken only when no `/check` or `/scan/tree` request is
waiting. A slot already in use can't be taken back, so a push check
that arrives during a sweep call waits for that one call. Production
`/check` model calls over three days: median 2 s, 90th percentile 10 s,
the slowest at 107 s. To keep the wait short, a sweep takes the slot for
one model call at a time, never for a sequence of calls, and a sweep
call's prompt is capped by `server.sweeps.max_prompt_tokens` (proposed
8,000). No preemption: cancelling vLLM mid-call wastes the work and adds
retry logic for a wait of seconds. (Builder check, my call.)

Detectors get the same treatment. Sweep batches use their own detector
gate (one batch at a time), not the gate `/check` uses, so a sweep
never holds a slot a push check is waiting for. (Builder check, my
call.) The semaphore already has an idle-only path (`TryAcquire`) and
a low tier (`AcquireLow`, used by tree mode). Whether sweeps reuse one
of those or get a third tier is left to the builder, as long as both
`/check` and `/scan/tree` always go first.

`server.sweeps.max_findings` caps findings sent to the model. Past it,
the rest are returned as unreviewed and `stats.truncated` is set.

### Failures

A sweep is long, so it records gaps instead of failing on the first
one. The portal always gets an honest account of what was covered.
(Builder check, my call.)

- **Model call fails or times out:** retry twice with backoff. Then the
  findings in that call are returned with status `unreviewed`, as
  `/check` does for a missing verdict, and counted in `stats`.
- **LLM unreachable:** the job pauses while `/readyz` would fail, up to
  `server.sweeps.llm_outage_max` (proposed 30 min), then fails.
- **Detector batch fails or times out:** retry once as smaller batches.
  Commits that still fail are listed in `stats.unscanned_commits` with
  the detector name. The substring search above still covers them for
  values found elsewhere.
- **Wall clock:** a job running longer than `server.sweeps.max_runtime`
  (proposed 24 h) fails. Steady push traffic can't keep a sweep
  `running` forever without the portal hearing about it.
- `failed` jobs return no verdicts, only the error and `stats`.

### `in_head`

After the walk, each reported value is searched for in the blobs of the
tree of `HEAD` as recorded in the bundle. If the bundle has no `HEAD`,
`in_head` is omitted and `stats` says so.

### Config

```yaml
server:
  sweeps:
    enabled: false
    dir: /var/lib/atalaia/sweeps
    max_bundle_bytes: 4GiB
    min_free_bytes: 10GiB
    max_running: 1
    queue_max: 2
    max_commits: 500000
    max_commit_diff_bytes: 1MiB
    max_findings: 2000
    detect_timeout: 60s
    max_prompt_tokens: 8000
    llm_outage_max: 30m
    max_runtime: 24h
    result_grace: 10m
    result_ttl: 24h
  clients:
    - name: portal
      fingerprints: true
      sweeps: true
```

All defaults are proposals. `max_bundle_bytes` needs measuring first
(see Storage).

### Storage

Repositories go to disk (Juan, 2026-12-09). go-git memory storage holds
objects decompressed, so RSS grows with the unpacked repository and
large repositories don't fit.

- **Layout.** `server.sweeps.dir` holds one directory per job, named by
  a random ID, mode 0700, owned by the atalaia user. Inside it: the
  uploaded bundle while it is being validated and indexed, then a
  packfile plus its index, written by go-git filesystem object storage.
  No `config`, no `HEAD` file, no hooks, no working tree. Atalaia never
  runs `git` or any detector's git mode on this directory.
- **Lifetime.** The job directory is removed when the job ends in any
  state, when a job is canceled, and when a queued job is dropped. At
  startup atalaia removes everything under `server.sweeps.dir`, since a
  crash or restart leaves orphans and no job survives a restart.
- **Startup checks.** The directory exists, is owned by the atalaia
  user, mode 0700, and is not group or world accessible. Atalaia
  refuses to start with sweeps enabled otherwise.
- **Space.** Before accepting an upload, atalaia checks free space on
  the filesystem is at least `max_bundle_bytes` times two (bundle plus
  index and pack during indexing) plus `server.sweeps.min_free_bytes`.
  Otherwise `503`.
- **Detectors.** Commit diffs are built in memory and fed to detectors
  through stdin as today. kingfisher's stdin copy goes to its
  `tmp_dir`, unchanged.
- **Systemd.** The deployment docs gain a `StateDirectory=` or a
  dedicated directory with `ReadWritePaths=`, so the rest of the
  filesystem stays read-only to the service.

Measured 2026-12-09 (branches and tags of each public repository,
`git bundle create --all`; walk = building every commit's diff,
detectors not included; one process, 16 cores):

| repository | bundle MB | job dir MB | index s | commits | diff MB | skipped at 1 MiB | walk s | peak RSS MB |
|---|---|---|---|---|---|---|---|---|
| git/git | 331 | 342 | 57 | 86,585 | 625 | 267 | 823 | 427 |
| rails/rails | 307 | 335 | 51 | 121,487 | 573 | 240 | 906 | 845 |
| golang/go | 499 | 520 | 87 | 74,247 | 568 | 1,021 | 1,510 | 845 |

- The job directory is about 1.05 times the bundle, so the 50 GB disk
  holds the default queue (three 4 GiB bundles plus one index) with
  room to spare.
- Memory stays under 1 GB, measured cumulatively across the three.
- All three exceed the first proposed `max_commits` of 50,000; the
  default is 500,000.
- Building diffs alone takes 14 to 25 minutes for these repositories;
  a sweep also runs detectors and the introducing-commit search, so
  expect a few times that before the model review.

Production host today: the atalaia unit has no memory limit. The root
filesystem is ext4 on LVM, not encrypted, 249 GB with 41 GB free (84%
used, mostly model weights). Secrets from swept repositories sit on
that unencrypted disk for the life of a job, and deleted blocks are
not wiped. Hence the encrypted sweep volume below.

### Observability

- One log line per job at start and at end: client, job ID, bundle
  size, commits, refs, findings, verdict counts, durations. No values.
- Metrics: jobs by final status, queued and running gauges, commits
  walked, model time spent on sweeps.
- Audit: when audit is on, one record per job with the same redaction
  rules as `/check`.

## Decisions made

By Juan:

- Sweep data on a throwaway encrypted volume on a new dedicated disk
  (2026-12-09).
- Repositories go to disk for the life of a job (2026-12-09).
- Upload a bundle; atalaia never fetches repositories (2026-12-09).
- One-time sweeps that can repeat, results to a portal (2026-12-09).
- Walk history in atalaia, run as background jobs (2026-12-09).

Proposals Juan heard and did not object to:

- The portal keeps all state across sweeps, keyed by fingerprint.
- Each secret is reported once, at the commit that introduced it.
- Results carry commit and date, not author.
- `/check` always goes ahead of a sweep.

## Sweep volume

Juan chose a throwaway encrypted volume (2026-12-09). The alternatives
were a plain directory on the root filesystem, and `/tmp`. On this host
`/tmp` is the same unencrypted ext4 (atalaia's `PrivateTmp=yes` puts it
under `/tmp/systemd-private-*`), so it has the same exposure as a plain
directory.

- A dm-crypt volume keyed from `/dev/urandom` at every boot, set up in
  `/etc/crypttab` the way encrypted swap is, formatted ext4 at boot and
  mounted at `server.sweeps.dir`. The key never touches disk, so after
  a reboot or power cut nothing written there can be read, deleted or
  not.
- Backing: a new virtual disk dedicated to sweeps (Juan, 2026-12-09),
  addressed in `crypttab` by its stable `/dev/disk/by-id` name. It
  holds nothing else, so it never competes with the root filesystem or
  model weights. Proposed size 50 GB: the worst case under the proposed
  caps is three queued or running 4 GiB bundles plus one indexed pack,
  under 25 GB, with room to raise the cap after measuring.
- atalaia does not set the volume up. It is host configuration, written
  up in `docs/deployment.md` with the exact `crypttab`, `fstab` and
  systemd ordering (`atalaia.service` requires the mount). The startup
  checks in Storage still apply.
- Free-space checks run against this volume, so a full volume refuses
  uploads and never touches the root filesystem.

## Left to the builder

- Path disambiguation in batched detector runs.
- The batch byte budget.
- Which semaphore tier sweeps use, within the priority rule above.
- Job ID format (random, unguessable).
- Package layout. The walker should take a go-git storer and not know
  about HTTP, so the CLI can reuse it.
