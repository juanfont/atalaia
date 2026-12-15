# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning: [SemVer](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.11.2], 2026-12-15

### Fixed

- **`/check` reports only what a diff adds.** trufflehog and
  kingfisher read the whole diff, and returned secrets on removed
  lines, such as a deleted file's, and on the unchanged lines shown
  around an edit, with an empty `file` and `line` 0. Callers took them
  for new. One seen on such a line and on no added one is now left
  out, and `stats.unlocated` counts it. A value found on no line at
  all, or verified live, is still returned without a file.

## [0.11.1], 2026-12-14

### Fixed

- **A line over 1 MiB no longer hides the rest of a diff.** Both diff
  parsers stopped at one, as a notebook with a large embedded image can
  hold, so `/check` ran gitleaks and the deep scan on nothing after it,
  later files included, and gave trufflehog and kingfisher findings
  from there no file or line. Lines of any length are now read. In a
  finding's context, a line over 4 KiB keeps only the part around the
  match.
- **Values decoded from base64 have a location.** trufflehog
  and kingfisher look inside base64, and `/check` reported what they
  found there with an empty `file` and `line` 0. They are now placed
  on the line whose base64 decodes to them.

## [0.11.0], 2026-12-11

### Added

- **History sweeps (`/sweeps`).** Opt-in background scans of a
  repository's whole history from an uploaded git bundle. Each secret
  is reported once, at the commit that introduced it, with its commit
  date and whether it is still in `HEAD`. The model reviews findings
  only while nothing else wants it. Off by default; clients need
  `sweeps: true`. See docs/api.md and docs/deployment.md, which
  describes the throwaway encrypted volume the sweep directory belongs
  on.

### Fixed

- **Diff lines are read by hunk counts.** A file line starting `++ `
  is written `+++ ` in a unified diff, and both diff parsers took it
  for a new file header: a file's content could reassign later lines
  to any path it named, misplacing `/check` findings, hiding them from
  gitleaks and giving the model the wrong context. Inside a hunk that
  still has lines to read, `+++ ` and `--- ` lines are now content.

## [0.10.3], 2026-12-09

### Fixed

- **Fallback locations must be confirmed.** v0.10.2 placed a rewritten
  trufflehog URL by its password alone and a multi-line value by its
  first line, so a short password or a decoy key earlier in the diff
  could put the finding on the wrong line and hand the model the wrong
  context. A multi-line value (trufflehog or kingfisher) now matches
  only whole within one run of added lines, and a URL's
  `user:password@` or password counts only on a line that also holds
  the URL's host. An unconfirmed value stays unlocated.

## [0.10.2], 2026-12-09

### Fixed

- **trufflehog findings in `/check` always carry a file and line.**
  trufflehog's stdin mode rewrites connection URLs (adds the default
  port, drops the path and query) and returns multi-line values whole,
  so its value was often not text from the diff and the verdict came
  back with an empty file and line 0. Atalaia now falls back to the
  value's first line, then a URL's `user:password@`, then its password.
  On the evaluation corpus this placed all 6 previously unlocated
  findings. The reported value is unchanged.

## [0.10.1], 2026-12-09

### Fixed

- **`make install-kingfisher` works again.** kingfisher's install
  script was removed upstream; the target now downloads the pinned
  release archive and checks its SHA-256.
- **`/scan/tree` refuses `.git` paths.** Uploaded git metadata would
  make the scratch directory a repository to kingfisher, which then
  reads history and alternates the client controls. kingfisher tree
  scans also pass `--git-history none`.
- **`/scan/tree` caps path depth and directory count.** A path may have
  at most 64 components and 1,024 bytes, and a request may create at
  most 10,000 directories (413 past that). tmpfs inodes cost RAM that
  the tmpfs size limit does not bound, so one request of deep paths
  could create millions of them.

## [0.10.0], 2026-12-09

### Added

- **Tree scan mode (`POST /scan/tree`).** Opt-in multipart upload of
  repository files into a per-request RAM-backed tmpfs directory
  (`server.tree.dir`, verified with `statfs` at startup and cleaned on
  startup and per request). Runs `gitleaks` per file in process and
  `trufflehog` / `kingfisher` in native directory mode so exact file
  and line positions and path allowlists apply across all copies of a
  secret. Adjudicates from file-backed context at lower LLM queue
  priority than `/check` and returns the same `CheckResponse` shape
  (without `discoveries`).
- **Verdicts and discoveries carry a `fingerprint`.** A keyed HMAC of the
  matched value, so one secret can be followed across files and commits
  while the `id` stays per location. It is absent unless a key is
  configured.
- **Named clients, each with its own token.** `server.clients` lists
  callers by name; each token comes from `ATALAIA_CLIENT_<NAME>_TOKEN`
  only, and a token in the YAML or under 32 bytes is refused at startup.
  A `server.auth_token` under 32 bytes still works, with a warning.
  Client names are at most 31 characters, shorter than any token, so a
  hex token pasted as a name is refused, and an invalid name is never printed.
  A client entry in the YAML takes only `name` and `fingerprints`; any
  other key, whatever its spelling, is refused. A config file that
  doesn't parse, or whose shape can't be read for secrets, is refused
  rather than let through, with a message saying which. Log lines and
  audit entries name the client. Tokens are compared as SHA-256 digests,
  so neither content nor length leaks.

### Changed

- **`detectors.kingfisher.rules` is passed as `--rules-path`**, a
  directory or file of extra rules for kingfisher 2.22.0. The old
  `--rules` flag no longer exists. Leave it empty to use the built-in
  rules.
- **Documented Qwen4-35B-A3B as the 40 GiB backend.** On the frozen
  holdout, with the same `gemma4_source` prompts, it passed 28/32 cases
  against 25/32 for Gemma 4 26B-A4B, and found 26/32 credentials against
  21/32. The serve command, the memory settings it needs (vLLM nightly,
  `VLLM_SPARSE_INDEXER_MAX_LOGITS_MB=64`, one sequence, 114,688-token
  context) and the full comparison are in `docs/deployment.md` and
  `internal/integration/testdata/QWEN4-2026-12-08.md`. No code change.
- **Fingerprints go only to clients allowed them.** A client declared
  with `fingerprints: true` gets them. Every other client, including the
  one authenticated by `server.auth_token` (now the client `legacy`),
  gets no `fingerprint` field. Anyone who could read fingerprints could
  submit a guessed value and compare it with stored ones. With no token
  configured, `/check` stays open and returns no fingerprints. A key
  set with no client allowed fingerprints logs a warning at startup.

- **Shorter previews.** `match_preview` keeps a head and tail by length
  in characters: none under 16, two at each end from 16 to 23, four from
  24. A 9-character password used to show 8 of its 9 characters. URLs
  with credentials also mask every query value (`?token=****&sig=****`)
  and drop the fragment. A URL without credentials that has a path
  other than `/`, a query or a fragment previews as `scheme://host/****`,
  the host shown by the length rule (`https://acct****.net/****`),
  since SAS tokens and webhook secrets live there; it used to show the
  last four characters of the signature. A bare `scheme://host` or
  `scheme://host/` gets the head and tail preview, since the host
  itself may be the credential, and so does a URL whose host has a
  colon without an all-digit port. A preview never equals the raw match,
  and a reason quoting a value already in preview form has it masked
  whole.

### Fixed

- **The kingfisher adapter works with kingfisher 2.22.0.** It used
  flags and an output format kingfisher no longer has (`--stdin`,
  `--rules`, flat JSON), so it failed on every scan. Its integration
  test only logged the error. It now reads stdin as `-`, parses the
  JSONL finding records and skips the audit and summary records,
  treats exit code 200 as findings, and fails on exit 200 with nothing
  parsed rather than reporting a clean scan. It passes
  `--no-update-check` always and `--no-validate` unless
  `detectors.kingfisher.validate` is set, and `--no-extract-archives`,
  so an archive in a tree request cannot be unpacked into RAM. A
  multi-line value such as a private key found in a diff loses the
  diff's `+` markers and is located by its first line. The integration
  tests run the real binary, and CI installs it.
- **kingfisher no longer writes diffs to disk.** It copies stdin to a
  temporary file. Its `TMPDIR` is now `detectors.kingfisher.tmp_dir`
  (default `/dev/shm`), which must be tmpfs.
- **kingfisher's rule cache is warmed at startup**, and Atalaia warns
  when kingfisher refuses the cache directory. Without a cache every
  scan spends about 10s compiling rules and times out.
- **A trufflehog path allowlist no longer breaks `/check`.** The only way
  to allowlist paths for `/scan/tree` was `--exclude-paths` in
  `detectors.trufflehog.extra_args`, which also reached `/check`'s
  `trufflehog stdin`. stdin rejects the flag, so every push scan lost
  trufflehog. The new `detectors.trufflehog.exclude_paths` goes to the
  filesystem scan only, and validation refuses a missing file.
- **Tree scans get their own detector timeout.** `server.tree.detect_timeout`
  (default 60s) replaces the diff-sized `detectors.parallel_timeout` (10s)
  for `/scan/tree`. A full 2,000-file, 10 MiB tree took gitleaks 7.6s on
  an idle 16-core machine.
- **Tree mode's swap and core-dump requirements are documented.** The
  design requires `MemorySwapMax=0` and `LimitCORE=0` so tmpfs pages and
  crash dumps never put secrets on disk. `docs/deployment.md` now says
  so, next to the tmpfs mount.
- **A reason quoting the bare value of a quoted match is scrubbed.** The
  value without its surrounding quotes or whitespace is masked too.
- **Quoted or padded connection strings are read as such.** A URL or DSN
  match in quotes or followed by a newline used to fall back to the
  head and tail preview, and a reason quoting its password was not
  scrubbed. Both now parse the value without the quotes or whitespace.
- **A reason quoting a URL's query value is scrubbed.** Every query
  value of 8 characters or more, as written and decoded, and every such
  parameter without `=` is masked. Shorter values are parameters such
  as `sp=r`, left alone. A username or password under 8 characters is
  masked only as a whole word, never inside another one.
- **A body over `server.max_body_bytes` is now 413, not 400.** Clients
  can tell "split the diff" from "malformed request". A body exactly at
  the cap is still accepted.

## [0.9.2], 2026-11-05

### Fixed

- **Deep-window splitting could loop forever.** A line of invalid UTF-8
  made only of continuation bytes left the splitter no rune boundary to
  cut at, so it never advanced and kept allocating. A crafted diff could
  pin a CPU and exhaust memory. The splitter now falls back to a raw
  byte cut and always makes progress. Introduced in 0.9.1.
- **`changeit` is dismissed only on JDK truststore lines.** 0.9.1 made it
  a global sentinel. On a line referring to `cacerts` or a truststore it
  is the public default protecting public CA certificates, and is still
  dismissed without a model call. Elsewhere, such as a keystore holding
  a private key, the model judges it, because a default password there
  is weak configuration worth reporting.
- **The access-key pairing rule applies only to identifier-shaped values
  from generic rules.** A value with a separator or all in lowercase
  (`root-user`, `miniouser`) is a chosen account name. Generated-looking
  keys and findings from vendor-specific detector rules go to the model
  even when a secret-key sibling sits next to them.


### Fixed

- **Deep reads no longer fail on diffs with very long lines.** Windows
  were split between lines only, so one line longer than a window (a
  notebook's embedded image, a minified bundle) became a window of any
  size. A 397 KB commit produced a 61,441-token prompt, the backend
  rejected it with a 400, and the whole deep read reported `failed`.
  Overlong lines are now cut into window-sized pieces that overlap by
  256 bytes, so a credential across a cut still appears whole.
- **Embedded binary data is elided from deep windows.** Base64 runs of
  16 KB or more are replaced by `[N bytes of base64 data omitted]`.
  Nothing in an encoded image reads as a credential, and each window
  of one cost a full model call: a 254 KB notebook image took the deep
  read past six minutes. It now takes one window and under two
  seconds. Detectors still scan the full diff, and short base64 such
  as an encoded secret is kept.
- **`changeit` is a sentinel.** The JDK ships its truststore and keytool
  examples with this public password. `keytool -storepass changeit` had
  been reported as a credential through the deep read, review
  included.
- **An access key paired with a secret key is dismissed as an account
  identifier.** When a value sits under an access-key-ID key
  (`access_key`, `aws_access_key_id`, `rootUser`, …) and a secret-key
  sibling (`secret_key`, `rootPassword`, …) is within four lines, the
  value is the S3 or MinIO counterpart of a username. It is dismissed
  without a model call. The adjudicator had confirmed such a value in
  half of its runs. AWS-format key IDs (`AKIA…`) and access keys with no
  secret sibling are still judged by the model, because some services
  call the secret itself an access key.

Three synthetic contrast pairs cover these cases (keystore_default,
s3_key_pair, notebook_blob).

## [0.9.0], 2026-10-18

### Added

- **Deep-scan review.** Every grounded deep discovery now goes through
  the adjudicator, the same default-dismiss judgement detector findings
  get, and only confirmed values are reported. The deep read proposes,
  the adjudicator decides, so one recall-posture model call can no
  longer raise an alert on its own. A discovery's `confidence` and
  `reason` are now the review's. Controlled by `llm.deep_scan.review`,
  **on by default**.

  Review borrows an idle LLM slot like the deep read and never queues
  behind adjudication. A value it cannot review (no free slot, or no
  verdict from the model) is withheld and `stats.deep_scan.status`
  becomes `partial` with reason `review deferred` or `review
  incomplete`, so an empty `discoveries[]` is never read as clean. A
  review error reports `status: failed` with an error starting
  `review: `; the request still succeeds. New fields
  `stats.deep_scan.review_dismissed` and `review_withheld`, and a new
  counter `atalaia_deep_review_total{outcome}`. `discovered` and
  `atalaia_deep_discoveries_total` now count what was returned, after
  review.

  Measured on the 194-fixture development set with the production
  profile pair: no false alarm on any negative fixture, against two
  without review. Replaying review five times on each of the 33 values
  the deep read reported: both false alarms dismissed every time, real
  credentials kept in 147 of 155 runs.

### Changed

- **`gemma4_source` adjudication decides a credential in a test by what
  receives it.** A test that builds its own receiver (local test app,
  in-memory fake, mock, settings override called through a framework
  test client) is synthetic. A test that sends the value to an actual
  service, including localhost, is a leak. The model had been
  dismissing anything "hardcoded in a test". On the frozen holdout set
  real credentials found rose from 126/144 to 132/144 with no false
  alarm on any negative; the development set gained two fixtures and
  lost none. The default `gemma4` profile is unchanged.

### Fixed

- **Three production false-positive shapes are ruled out by fixed rules
  instead of model judgement.** Keys naming where a secret lives
  (`*_FILE_NAME`, `*_FILE`, `*_PATH`, `*_DIR`, `*_NAME`) no longer trip
  the aggressive gitleaks rule; the adjudicator had confirmed such a
  filename 4 times in 10. Grounding rejects formatting text (`\n`,
  `\r`, `\t` escapes or HTML markup around display text) and shell
  command substitutions (`$(...)`), and the source-literal catalogue no
  longer offers either to the deep read. Three synthetic contrast
  pairs cover them.
- Distinguish encrypted credential storage from exposed credentials in both Gemma
  prompt stages, including the source-selection profiles. Keep encoded bearer
  tokens, plaintext credentials and exposed decryption secrets reportable.
  Add twelve synthetic contrast cases covering encrypted payloads and adjacent
  credentials. Private-key reporting is unchanged. See the
  [ciphertext regression results](internal/integration/testdata/CIPHERTEXT.md).

## [0.8.1], 2026-09-25

### Fixed

- **Deep reads and adjudications no longer fail when Gemma 4 thinks until
  `max_tokens`.** With `enable_thinking: true` the model occasionally
  reasons for the whole output budget and never writes its answer. On
  atalaia's forced tool calls vLLM 0.20.2 answers that with a 500 from an
  unhandled assert, instead of the `finish_reason: length` response that
  atalaia already retries. In production it surfaced as `deep window N/M:
  llm status 500` on about 1% of scans; every such call ran ~29 s, the
  time to exhaust 4096 tokens.

  Two changes. A backend 5xx is now retried once, like a truncated
  response; 4xx and transport errors still are not. And a new
  `llm.thinking_token_budget` (default 0, off) caps reasoning per call:
  vLLM closes the thinking block at the cap and the model still answers.
  vLLM honours it when started with `--reasoning-parser gemma4`. It must
  stay below `context_budget.output_tokens`; config validation enforces
  that. Validated at 2048 on the round-4 holdout: 32/32 credentials found
  and 32/32 clean over two runs, no truncated calls, same latency.

## [0.8.0], 2026-09-16

### Added

- Add opt-in source-literal selection for deep scan and the validated
  `gemma4_source` / `gemma4_source_deep` prompt pair. Models can select escaped
  source values by window-local IDs; unknown IDs fail and exact grounding remains.
  Freeze 32 additional contrast cases, bringing the corpus to 336 fixtures.
  See the [round-four comparison](internal/integration/testdata/ROUND4-CONTINUATION.md).

- Freeze 48 additional synthetic cases for quality-first validation, including
  mock scope, separate live clients, source escaping and credential roles.

- Add a test-only stage recorder and evaluation summaries for raw synthetic
  cases, completion status, token usage, reasoning and latency. Freeze 40 new
  contrast pairs for evaluation after prompt selection. Add an optional
  `llm.enable_thinking` backend-template override.

- Expand the evaluation corpus from 26 to 176 fixtures with 75 paired
  positive/negative scenarios across languages, test frameworks,
  deployment configuration, credential formats, encodings and diff
  boundaries. Add offline fixture integrity checks, channel-independent
  credential assertions, strict alert/unreviewed limits, tag filtering,
  separate recall and clean-scan summaries, and an adjustable corpus
  runner timeout. These are challenge cases; model failures remain
  visible instead of being removed from the corpus.

### Fixed

- Recommend explicit thinking on for the evaluated Gemma deployment. Preserve
  candidate prompt experiments and fresh-holdout results, including the recall
  regressions that prevented adopting those templates. Keep the backend default
  unchanged. See the [round-three evaluation](internal/integration/testdata/ROUND3.md).

- Scrub credential components from explanations when a model returns a whole
  connection string. Mask MySQL DSN userinfo in previews, including short
  passwords that generic head/tail masking could expose.

- Preserve function-shaped passwords when added source proves they are a
  complete quoted literal or a password inside a quoted connection string.
  Keep rejecting unquoted calls and interpolation.

- Sort deduplicated findings and their detector provenance deterministically.
  Concurrent scanner/rule completion can no longer reorder prompts or change
  which findings survive a request cap.

- Recover malformed or truncated LLM completions with at most one replacement
  under the original deadline and per-attempt token limit. Count actual attempts and
  retain failed deep-scan progress. Remove model-response excerpts and backend
  bodies from error messages so those paths cannot echo credential bytes.

- Refine deep prompting around explicit test-server authentication setup
  and credentials sent to existing services. Record the unchanged-corpus
  [before/after measurement](internal/integration/testdata/IMPROVEMENTS.md)
  and keep remaining model failures visible.

- Locate Gitleaks secret captures at their actual line, including captures
  inside multiline matches. Normalize single-line Kubernetes Secret
  scalars so overlapping rules deduplicate into one finding.
- Preserve literal MySQL DSNs containing `tcp(...)` during deep grounding;
  parentheses alone no longer imply a function reference. Reject basic
  authentication pairs whose password is only a runtime variable.

- Require a recognized private-key PEM header during deep grounding.
  Public keys and certificates cannot become discoveries merely because
  the model labels them private keys. Reject PEM closing delimiters as credentials.

- Teach both prompt profiles to distinguish credentials created by a
  test from credentials used to access an existing service. Deep scan
  accepts an internal `test_data` classification that grounding drops,
  so a model can explicitly reject a synthetic credential even when its
  bytes occur in the diff. Public discovery kinds are unchanged. Add corpus
  fixtures for a test-client token, an opaque-token variant, and a
  password used by a test against an existing service. Deploy the updated
  binary and prompt templates together so `test_data` is discarded.
- Send `temperature: 0` explicitly in LLM requests. JSON serialization
  previously omitted zero, leaving the backend's sampling default in
  effect despite adjudication and deep scan requesting zero.

- **Deep scan no longer reports `KEY=value` lines, placeholders, or
  usernames as secrets.** Seen in production: six "credentials" from a
  `.env.example` reached a Teams card, among them `POSTGRES_USER=test`
  described by the model itself as "a plain-text username". The model
  had returned whole assignment lines; they grounded verbatim, so the
  value the length and placeholder checks should have examined (`test`)
  was never seen, and the preview redacted the key name instead of the
  secret (`POST****test`).

  Grounding now recognises assignment-shaped candidates (`KEY=value`,
  `key: value`, `export`/`const`/`let`/`var` declarations), locates the
  line by the full text the model returned, and reports the value. The
  value is what the min-length, sentinel and placeholder checks see,
  and what the id and preview describe. Two new rejections: values that
  are filler by convention (`test`, `changeme`, `root-token`, `dummy`,
  `<your-key>`, `{{template}}`, one repeated character, and a short
  list of the like), and keys that name identities or addresses rather
  than secrets (`_USER`, `_HOST`, `_PORT`, `_EMAIL`, `_CLIENT_ID`, ...).
  A URL with embedded credentials is a secret under any key, so
  `DATABASE_URL=postgres://app:PASS@host` still reports. The deep
  prompt now also asks for the value rather than the line, and says
  that usernames, hosts and ids are not credentials and that
  `.env.example`-style files hold placeholders by convention. New
  corpus fixture `deep_env_example` gates it.

## [0.7.0], 2026-09-08

### Fixed

- **Deep scan no longer starves adjudication or 503s the scan.** In
  0.6.0 the deep read joined the same LLM queue as adjudication, with
  the same priority, counting against `queue_max` and holding the slot
  for every window. At production push volume on a single-slot backend
  the deep reads filled the queue, arriving adjudications hit queue
  full, and the whole request 503ed: the cheap, valid detector-driven
  verdicts were thrown away to make room for the lower-trust channel.
  Reported from a GitLab watcher at ~54 scans/min: roughly half of all
  scans marked untrustworthy, deep mode halving trust instead of adding
  coverage.

  The deep read now never queues. It takes the LLM slot only when one
  is free and no adjudication is waiting for it, one window at a time,
  and steps aside on contention. It also runs after adjudication rather
  than alongside it, so it cannot delay its own request's verdicts.
  Under load it reports `stats.deep_scan.status: deferred` (nothing
  scanned) or `partial` (some windows scanned) and the shallow result
  goes out as a normal 200. **API note:** `deep_scan` gains `status`
  (`complete|partial|deferred|skipped|disabled|failed`), `reason` and
  `windows_scanned`; branch on `status`. `ran` is kept for
  compatibility. `atalaia_deep_scan_total` is now labelled with the
  same status strings.

### Added

- Selective deep scanning, for high-volume instances:
  `llm.deep_scan.max_added_lines` skips the biggest diffs and
  `llm.deep_scan.sample_rate` runs the deep read on a uniform fraction
  of eligible requests. Both shed load while keeping the coverage deep
  exists for. The existing `require_findings` is not a load lever: it
  restricts the deep read to diffs the detectors already flagged, which
  drops the zero-finding diffs where an unflagged secret most often
  hides. All three report `status: skipped` with the rule named. `llm.deep_scan.admission_wait` (default 1s) bounds how
  long the deep read waits for a free slot on a lightly loaded server;
  it never waits behind a queued adjudication.

## [0.6.0], 2026-09-03

### Added

- **Deep scan**: an opt-in second LLM pass that reads a diff cold and
  reports credentials no detector flagged. Off by default
  (`llm.deep_scan.enabled`), requested per-request with `"deep": true`
  in the JSON body or `?deep=1` on the raw-diff content types.

  It closes a gap with two symptoms. The silent one: a diff whose only
  detector finding is a genuine false positive, with a real credential
  elsewhere that no rule matches, returns all-dismissed with clean
  stats and reads as "no secrets". The loud one: in whole-diff mode the
  model can *see* that credential but has no way to report it, so its
  only channel is the verdict on the flagged string — a `confirmed`
  pointing at the false positive with a `reason` describing a different
  value entirely.

  The deep read packs the diff's added lines into budget-sized windows
  and asks the model for values only: no file, no line, no id. Every
  returned value is then located in the diff with `LocateInDiff`;
  anything not found is discarded. A hallucinated secret and a
  hallucinated line number are both inexpressible by construction.

  Results land in a new `discoveries[]` response field, **disjoint from
  `verdicts[]`** and lower trust: model judgement grounded against the
  diff, with nothing else corroborating it. It must not gate a merge
  unreviewed. New `stats.deep_scan` block reports whether it ran, its
  coverage, and `ungrounded ÷ candidates` — the model's hallucination
  rate, measured directly. New metrics `atalaia_deep_scan_total`,
  `atalaia_deep_candidates_total`, `atalaia_deep_ungrounded_total`,
  `atalaia_deep_discoveries_total`, `atalaia_deep_windows`,
  `atalaia_deep_latency_seconds`. New `prompt_deep` fingerprint on
  `/version`. Discoveries are written to the audit log under the same
  redaction rules as verdicts.

  **Operational notes.** A deep request costs an LLM call even with
  zero detector findings, and takes up to `deep_scan.max_windows`
  sequential calls: size client timeouts from
  `max_windows x llm.request_timeout`, not from normal `/check`
  latency. It also occupies two `queue_max` waiters (adjudication plus
  the deep read), halving effective queue capacity for deep callers.
  For non-gating callers — a webhook watcher, not a pre-commit hook.
  A deep failure never fails the request; it reports in
  `stats.deep_scan.error` and `verdicts[]` stands alone.

  Measured against Gemma 4 E4B before release: false alarms 0/9 across
  three clean fixtures, hallucinated (ungroundable) values 0, recall
  ~95% on a basic-auth password in a URL that no gitleaks rule matches.
  Getting there meant fixing two observed failure modes: the model
  answering with an empty list in five tokens before reading (prompt),
  and reporting the first credential in a window and stopping, so a
  second file's secret went unmentioned (windows now hold one file
  each). The residual is serving non-determinism, not atalaia: a
  logging proxy confirmed the request bytes are identical across runs,
  and the same prompt driven by hand scored 15/15.
  Getting there took two tuning findings. Window size drives recall (3/5
  at ~20k tokens per window versus 5/5 at ~4k), hence
  `deep_scan.window_tokens` (default 4000) sized independently of
  `llm.context_budget`. And the first prompt was suppressing recall by
  telling the model an empty list was the expected answer; naming the
  shapes regex misses instead took the quirk case from 5/10 to 9/10 with
  no precision cost. An empty `discoveries[]` is not proof of a clean
  diff.

  Six corpus fixtures behind `make smoke-corpus-discovery`, every
  premise verified against gitleaks rather than assumed: `deep_quirk`
  (the reported bug, gating both symptoms), `deep_quiet` and
  `deep_references` (the false-alarm gate), `deep_sentinel_cold`,
  `deep_private_key` (the collision case), and `deep_multiwindow`.
  Design doc: `docs/superpowers/specs/2026-08-05-deep-scan-design.md`.

## [0.5.6], 2026-06-29

### Changed

- Gap-filled findings are now the distinct `unreviewed` verdict, not a
  false `confirmed`. When the model returns no usable verdict for a
  finding, atalaia used to fall back to `confirmed @ 0` — which the
  watcher then emailed as a credential, so a model hiccup became a false
  alert. The fallback is now `unreviewed @ 0` (new `apitypes`/`llm`
  verdict constant): neither confirmed (don't page) nor dismissed (don't
  drop) — retry the scan or send it to a human. New `stats.unreviewed`
  count and `atalaia_verdicts_total{verdict="unreviewed"}`. **API note:**
  `Verdict.verdict` can now be `"unreviewed"`; consumers must handle it
  (the deployment.md watcher example does — it re-enqueues). With fixes
  #1 and #2 already making gap-fills rare, this stops the residual ones
  from ever reading as "confirmed".

### Fixed

- Oversized diffs no longer 502 on the model's context limit. The
  token-budget estimate was `chars/4`, but diffs and source tokenize
  denser (~2.5-3 chars/token), so it under-counted: a too-big diff
  passed the budget check, was sent whole, and vLLM rejected it with a
  400 (`maximum context length 131072 ... prompt contains 123073
  tokens`). The estimate is now a conservative `chars/3`, so big diffs
  correctly route to per-finding context-window mode. Additionally, a
  single finding can no longer overflow a call on its own: its match is
  bounded (`maxMatchChars`) and its context window is clamped to the
  per-call budget, so a finding inside a minified/generated line is
  adjudicated with degraded context instead of failing the whole
  request. Unit tests cover the estimate, the clamp helpers, and that
  no batch exceeds budget even with a 200 KB match; a `minified_line`
  corpus fixture (64 KB single line) guards the end-to-end path.

## [0.5.5], 2026-06-29

### Fixed

- Large commits no longer flood false "confirmed" alerts. Atalaia
  batched findings into LLM calls by input-token size only, never by
  count, so a commit with many findings (observed: 42 in one 258 KB
  diff) was sent to the model in a single call. Small models reliably
  return a verdict per finding only up to ~10-15; the tail came back
  with no/mismatched ids and gap-filled to the conservative
  `confirmed @ 0` fallback (~20 of 42), which the watcher then emailed.
  New `llm.max_findings_per_call` (default **10**) caps findings per LLM
  request; everything beyond is split into more calls whose verdicts
  merge into the same response. **Purely internal — the `/check`
  contract is unchanged** (every finding still adjudicated and returned;
  only `stats.llm_calls` and latency rise for big diffs). Distinct from
  `max_findings_per_request`, which truncates. On the real 42-finding
  commit this cut gap-fills from ~20 to ~0. Guarded by a unit test
  (batching + merge, no gap-fills) and a 40-finding `many_findings`
  corpus fixture asserting `max_confirmed: 0`.

### Added

- Corpus coverage for the variable-interpolation false-positive class
  that has been the main source of bogus alerts: `ci_var_curl_auth`
  (`curl -u "${TOKEN}:"`) and `env_var_in_url` (a `${TOKEN}` clone URL),
  both generic. The class now trips CI on a prompt regression instead of
  a developer's inbox.
- Cross-language and secret-type corpus coverage: `js_env_ref`
  (`process.env.*`) and `go_env_ref` (`os.Getenv`) exercise the
  reference-dismissal rule outside Python/PHP, and `jwt_literal` adds a
  hardcoded-JWT confirm case distinct from the AWS/GitHub/opaque-token
  fixtures.
- Repeated-sampling corpus mode. `INTEGRATION_REPEAT` (default 1) scans
  each fixture N times and asserts a **per-fixture** agreement threshold,
  surfacing the model's residual non-determinism that a single sample
  hides — the exact gap that let a ~4% confirm flake reach production.
  The per-fixture gate is strict (`INTEGRATION_MIN_FIXTURE_AGREEMENT`,
  default **0.99**) and distinct from the lenient aggregate floor
  (`INTEGRATION_MIN_AGREEMENT`, 0.80) used for single-sample per-commit
  runs. `make smoke-corpus-deep` runs at 20×; the per-fixture log shows
  the verdict distribution (e.g. `dismissed=20`). All 14 fixtures hold
  100% at 20× (300/300).

## [0.5.4], 2026-06-21

### Changed

- Reframed the gemma4 system prompt around its actual mission: it is the
  precision stage that throws out the high-recall scanners' mistakes,
  not a neutral adjudicator. The old prompt ended with "when in doubt,
  prefer confirmed" — a tie-break toward false positives — and framed
  the task as weighing both sides. Under vLLM's temperature-0
  non-determinism that produced a steady ~4% confirm rate on plainly
  bogus matches (e.g. `curl -u "${TOKEN}:"`), and a watcher that
  re-scans each commit many times turned that tail into recurring alert
  emails. The new prompt: leads with the mission and a default-dismiss
  posture; makes "a `$VAR`/`${VAR}`/lookup is a reference, not a literal,
  so dismissing it can never miss a leak" an absolute, zero-risk rule;
  removes the confirm-bias tie-break; and keys the decision on
  literal-vs-reference rather than entropy, so low-entropy hardcoded
  passwords still confirm while documentation/test examples dismiss.
  Measured at high N (20-150 runs/case): the `${VAR}` false-positive
  class drops 4% -> 0% confirm, while real keys, low-entropy passwords,
  test fixtures, and doc examples all hold at 100%. Prompt fingerprint
  (visible at `/version`) becomes `gemma4:0edf91cb86ae`.

## [0.5.3], 2026-06-21

### Added

- `pass` added to the aggressive gitleaks rule's keyword set (regex +
  prefilter). Identifiers like `$DB_PASS` use the token
  `pass`, not `password`/`pwd`, so an assignment such as
  `$DB_PASS = 'Hunter2'` was not matched on its own line. A real commit
  was only flagged because of an incidental `echo "...".$DB_PASS` debug
  line, which captured the *variable reference* (`.$DB_PASS.`) rather
  than the literal — the alert pointed at the wrong line and the model
  confirmed it on context, not on the matched value. With `pass` the
  literal is caught directly on its assignment line (confirmed for the
  right reason) and the incidental variable-reference match now dismisses
  cleanly. New `hardcoded_db_password` corpus fixture guards it; the
  corpus holds 10/10.

### Fixed

- Documentation consistency: the license is BSD-3-Clause (matching the
  `LICENSE` file) everywhere. The README badge, license fence note, and
  license section previously claimed Apache 2.0, which disagreed with
  the actual `LICENSE` — corrected across the README, container OCI
  labels, Dockerfile, and code comments. The trufflehog AGPL subprocess
  fence is unchanged; BSD-3-Clause is permissive and keeps Atalaia
  distributable exactly as before.
- Standardised the example LLM model string on `google/gemma-4-E4B-it`
  everywhere (README, deployment and API docs, test fixtures). A few
  spots still referenced the older `E2B` variant.

### Added

- Grafana dashboard under [`docs/grafana/`](docs/grafana/): an
  effectiveness-first view (false positives prevented, real secrets
  confirmed, noise filtered, model answer rate) with operational health
  collapsed below, plus recommended Prometheus alert rules.

## [0.5.2], 2026-06-18

### Security

- The LLM's free-text `reason` is now scrubbed of the raw matched value
  before it leaves the process. The model sometimes quoted the credential
  verbatim in its explanation ("the value 'sOqYB…Zx9y' is a literal API
  key"), so the raw secret rode out in the `/check` response, the audit
  reason, and any downstream alert/email even though `match_preview` was
  correctly redacted. `redact.Scrub` replaces any verbatim occurrence of
  the match with its redacted preview, and the prompt now instructs the
  model not to quote values. The match preview remains the only form of
  the value ever surfaced.

### Added

- `/version` now reports a `prompt` field: the loaded prompt's
  `profile:hash` fingerprint (e.g. `gemma4:8116c54e48f5`). It changes
  whenever the on-disk template changes, so an operator can confirm the
  live prompt matches the release. This makes a stale prompt detectable
  instead of silent — a deploy that updates the binary but not the
  `prompts/` directory keeps running the old prompt, which silently
  reverted three releases' worth of false-positive fixes before it was
  caught.

## [0.5.1], 2026-06-18

### Changed

- Hardened the gemma4 system prompt so the "judge the matched value, not
  the surrounding code" rule explicitly takes precedence over downstream
  use, and generalised it to cover any reference-or-expression match
  (bare variable, named-argument pass-through, field/attribute access,
  config/env/secrets lookup, call, or interpolation) across languages,
  rather than the Python-shaped examples it carried before. The trigger
  was a `token=token` argument pass-through: the aggressive rule
  captures the bare variable `token`, and the model — acknowledging it
  was "a variable being passed to a function call" — still confirmed it
  ~10% of the time (4/40 runs at conf 0.7-0.9) because the value flows
  into an API call. vLLM is non-deterministic even at temperature 0, so
  that tail surfaced as a spurious alert. With the precedence rule the
  same finding dismisses 40/40; the three confirm fixtures still confirm
  30/30, so recall is unaffected. New `kwarg_passthrough` corpus fixture
  guards it.

## [0.5.0], 2026-06-18

### Fixed

- Detector scans no longer self-kill under a burst. The detect-stage
  deadline (`detectors.parallel_timeout`) used to start at request
  arrival and cover the time a scan spent *queued* behind the
  concurrency cap. With `max_concurrent_scans=1`, a backfill burst
  serialized every scan, so requests staircased past the 10s deadline
  while still waiting in line and got killed (trufflehog `signal:
  killed`, gitleaks `context deadline exceeded`) — each then returned
  `200` with zero findings, a silent false "clean". The per-scan clock
  now starts only once a detector holds its slot; queue wait is bounded
  by the caller's request deadline instead.

### Changed

- An inconclusive scan (every detector failed and nothing was found)
  now returns **503**, not a `200` with empty verdicts. A caller can no
  longer mistake a scan that never ran for a clean diff; 503 is
  retryable and matches the existing queue-full behaviour. Partial
  failures (one detector errors, another produces findings) still
  return `200` with the findings, and the failure is surfaced in the
  new `stats.detector_errors[]` field (`{detector, error}`).
- In-process gitleaks is exempt from `max_concurrent_scans`. It spawns
  no process, so gating it only added queue latency. Only subprocess
  detectors (trufflehog, kingfisher) — which pay full startup cost per
  invocation — are bounded by the cap now.
- `detectors.max_concurrent_scans` default is now `GOMAXPROCS` (was
  `1`). With queue wait decoupled from the scan deadline and gitleaks
  exempt, the cap's only job is bounding subprocess startup; `1`
  needlessly serialized bursts. `<= 0` still means unbounded.

## [0.4.1], 2026-06-18

### Changed

- Hardened the gemma4 system prompt to dismiss matches that are code
  rather than literal credentials: variable/attribute names, function
  or method calls, env lookups, format strings. With the aggressive
  gitleaks config flooding more, the model was confirming things like
  `access_token = token_data.get("access_token")` (the captured value
  is a method call, the real token is fetched at runtime and never in
  the diff). It now dismisses those. New `code_expression` corpus
  fixture, drawn from a real false positive, guards it; E4B holds 7/7
  on the corpus across runs.

## [0.4.0], 2026-06-18

### Added

- `gitleaks-aggressive.toml`: a bundled high-recall gitleaks config.
  Extends the gitleaks default ruleset with one secret-assignment
  rule modeled on gitleaks' own `generic-api-key`, with the entropy
  gate removed, the value charset widened to capture special
  characters, the min length lowered to 6, and the keyword no longer
  `\b`-anchored so env-var-style names hit too (`DB_PASSWORD=…`,
  `MY_SECRET=…`). It deliberately floods: it catches low-entropy and
  special-character secrets the stock rules skip (`password: hunter2`,
  `password: a324kj\#…`), and the LLM filter removes the extra noise. Point `detectors.gitleaks.config` at it
  to enable; bundled into the container at
  `/etc/atalaia/gitleaks-aggressive.toml` and the release tarball.
  The example config now recommends it.
- `detectors.max_concurrent_scans` caps how many detector scans run
  at once across all in-flight requests (default 1). Subprocess
  detectors (trufflehog, kingfisher) are expensive to start; without
  a cap, a burst of concurrent `/check` calls (e.g. a webhook
  backfill) spawned one process per detector per request all at once,
  saturated the host, and the processes then blew
  `detectors.parallel_timeout` and got SIGKILLed. With the cap the
  scans queue instead and each runs on an unsaturated box. `<= 0`
  restores the old unbounded behaviour. Scans turned away while the
  request's context is already cancelled error out without spawning
  a process.

## [0.3.0], 2026-06-17

### Added

- Background LLM reachability watcher. A goroutine pings the LLM
  every `llm.healthcheck_interval` (default 30 s) and caches the
  result; `/readyz` reads the cached state instead of probing on
  every call. The cache caps probe traffic at a steady 2 req/min
  regardless of how often the orchestrator hits /readyz. If the
  goroutine dies or the host wedges (last probe older than 3×
  interval), the cache fails closed to "not ready" so traffic is
  shifted off the pod instead of serving stale 200s.

### Changed

- `INTEGRATION_MIN_AGREEMENT` default bumped to 0.8. The corpus
  hits 6/6 cleanly on Gemma 4 E4B with tools and FP8; a lower
  floor wasn't catching regressions any more.

## [0.2.1], 2026-05-17

### Added

- `POST /check` accepts a caller-supplied `X-Request-ID` header
  and uses it as the `request_id` (in the response body, the
  per-request log line, the audit entry, and the `X-Request-ID`
  response header). When the header is missing or fails validation
  (≤ 128 chars, alphanumeric plus `-_.:`), atalaia mints a ULID
  as before. Lets callers propagate their own trace IDs across
  the stack.

## [0.2.0], 2026-05-15

### Added

- `github.com/juanfont/atalaia/apitypes`: public Go package with
  the wire-shape types (`CheckResponse`, `Verdict`, `Detection`,
  `Stats`, `HealthzResponse`, `VersionResponse`, `ErrorResponse`,
  `CheckRequest`, `Verdict*` constants). External consumers can
  decode `/check` responses without redefining the schema. Stdlib
  only, no transitive pull-in of gitleaks, vLLM SDKs, viper, or
  any other server-side weight. Includes a JSON-roundtrip test
  that locks down the tag set.
- `docker-compose.yml` quickstart: bundles atalaia with a local
  Ollama serving `qwen2.5:1.5b`. `docker compose up -d` then POST
  diffs to `localhost:8080`. The first call triggers a one-time
  model pull. Slow on CPU but good enough to try the pipeline end
  to end without standing up a GPU.

### Changed

- `internal/api/types.go` removed. Call sites in `internal/api`
  now reference `apitypes.Verdict`, `apitypes.CheckResponse`, etc.
  directly. Flag-day rename, no compatibility aliases.
- `VerdictPendingLLM` constant dropped. Was a milestone-3
  placeholder that never appeared in a shipped response.
- README quickstart leads with the compose flow; the
  build-from-source path moves to a subsection.

## [0.1.0], 2026-05-15

First public release. The regex-then-LLM secret filter described in
the design doc, end to end: detectors, dedup, LLM adjudication with
tool calling, observability, container, CI.

### Added

- **Config schema** (server, detectors, llm + context budget +
  profiles, observability + audit, tailscale, log) loaded via Viper
  with the `ATALAIA_` env prefix.
- **CLI tree**: `serve`, `validate`, `probe`, `version` (cobra
  subcommands) with `-c/--config` and per-subcommand RunE.
- **Detector layer** behind a `Detector` interface. Adapters for
  gitleaks (in-process library, MIT), trufflehog (subprocess, AGPL
  fence), kingfisher (subprocess, opt-in). Unified-diff walker
  tolerant of trailing-space-stripped context lines. Dedup by
  `(file, line, match)` with detection-trail preservation.
  Per-detector custom config files and `extra_args` escape hatches.
  Trufflehog invocations include `--no-update` so the binary works
  in read-only containers.
- **Redaction** (`internal/redact`). URL-aware mask that keeps hosts
  visible, head/tail-keep fallback for opaque tokens.
- **HTTP API**: `POST /check` (text/x-diff or JSON), `GET /healthz`
  (liveness, always 200), `GET /readyz` (readiness, probes the LLM
  and returns 200/503), `GET /version`. ULID request IDs. Max-body
  cap, parallel-detector timeout, configurable idle timeout. Optional
  bearer-token auth on `/check` via `server.auth_token` (or
  `ATALAIA_SERVER_AUTH_TOKEN`); probes and `/version` stay open.
  Per-request structured log line with request_id, sizes, verdict
  counts, stage timings. No raw matches.
- **LLM filter** (`internal/llm`):
  - OpenAI chat-completions client.
  - Semaphore with `queue_max` ⇒ HTTP 503 when full.
  - Short-circuits: verified ⇒ confirmed (1.0), known sentinels
    (`AKIAIOSFODNN7EXAMPLE`, `sk-test-…`, `ya29.dummy`, …) ⇒ dismissed
    (1.0).
  - **Tool calling** (default on, `llm.use_tools: true`): sends a
    `submit_verdicts` function with the verdict schema, parses
    `tool_calls[0].function.arguments`. Eliminates structural
    failures on any tool-supporting backend (Gemma 4 with
    `--tool-call-parser gemma4`, Qwen 2.5 with
    `--tool-call-parser hermes`, Mistral, etc.).
  - Content-parsing fallback for backends without a tool-call
    parser (`llm.use_tools: false`). Accepts both
    `{"verdicts": [...]}` envelope and bare top-level arrays; the
    user prompt template carries an inline JSON shape example so
    non-Gemma backends still produce the right shape.
  - Gap-fill for findings the model didn't decide (conservative
    `confirmed` at confidence 0, metric-bumped).
- **Tiered context**: single-call when the diff fits the input
  budget. Per-finding mode otherwise, with ±N context windows packed
  into sequential batches under a single semaphore slot. Hard
  `max_findings_per_request` cap surfaced as `truncated: true` in
  stats.
- **Observability**:
  - Prometheus metrics on a dedicated listener
    (`observability.metrics_addr`): `atalaia_check_requests_total`,
    `_check_duration_seconds`, `_detector_findings_total`,
    `_detector_errors_total`, `_verdicts_total`, `_llm_inflight`,
    `_llm_queue_depth`, `_llm_missing_verdict_total`.
  - Opt-in JSONL audit sink (`observability.audit`). Raw matches
    only when `reveal_matches: true`. Preview-only by default.
- **Optional `tsnet` listener** (`tailscale.enabled`). Main router
  binds on a Tailscale or Headscale tailnet. `listen_only` toggles
  the additional host listener. Auth key must come from
  `ATALAIA_TAILSCALE_AUTH_KEY`. A YAML-level linter rejects it
  appearing literally in the config file.
- **Release plumbing**: GitHub Actions CI (unit + integration jobs);
  goreleaser config and tag-triggered release workflow producing
  linux/darwin × amd64/arm64 tarballs with the `atalaia.Version`
  ldflag wired; multi-arch container image published to
  `ghcr.io/juanfont/atalaia` per tag, bundling pinned `trufflehog`
  and `kingfisher`, runs as a non-root user, prompts at
  `/etc/atalaia/prompts/`.
- **Local make targets**: `make test-integration` mirrors the CI
  integration job. `make smoke CONFIG=…` runs a single-fixture
  end-to-end against a real LLM. `make smoke-corpus CONFIG=…` runs
  the full integration corpus (six fixtures under
  `internal/integration/testdata/diffs/`) and grades aggregate
  agreement (`INTEGRATION_MIN_AGREEMENT`, default 0.6).
- **Docs**: `docs/deployment.md` covers systemd, container, reverse
  proxy + TLS, and tailscale-only shapes, plus a worked GitLab
  webhook integration (Go watcher sketch + operational checklist).

### Security

- No outbound calls in the default configuration. Trufflehog runs
  with `--no-verification`. The only network egress is to the
  configured LLM endpoint.
- License fence: trufflehog (AGPL-3.0) is always a subprocess.
  Atalaia ships under BSD-3-Clause.
- No raw matches in API responses or non-audit logs.
