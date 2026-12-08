# Tree scan mode: design

**Status:** proposed, 2026-12-07. Not built.
**Caller:** Panopticon's full scan ("Scan this project"), which today sends a repository's current tree to `/check` as fake diffs.
**Related:** Panopticon's `docs/superpowers/specs/2026-12-07-secrets-review.md`, sections 9.4 and 10.

## Intent

Atalaia reads diffs. A client that wants a repository's files as they are now has to write each file as a diff that adds it whole and send those to `/check`. That works, but it gives wrong answers for two of the three detectors:

- **trufflehog and kingfisher read stdin** and report a value, not where it was. Atalaia places each value at the **first** place it appears in the request (`detector.LocateInDiff`). A tree chunk holds many files. The same key in five files gives five findings that all point at the first file, which then de-duplicate into one verdict. For push diffs this is rare; for a whole tree it is common (the same credential copied across environments).
- **Path rules don't apply.** On stdin those detectors can't see paths, so their path-based allowlists (fixtures, lockfiles, vendored code) do nothing.
- The fake diff headers carry raw paths, so unusual file names need quoting the way git does, and every file goes through diff parsing for nothing.

A tree mode takes files directly and runs each detector the way it reads files best.

## Decided with the owner

- **Nothing on persistent disk.** Secrets in the request must never be written to a persistent filesystem.
- **A RAM-backed temporary directory is acceptable** for that. This lets trufflehog and kingfisher run in their native directory modes instead of stdin.
- **Multipart, not tar**, for the request body: no link, device or header types to defend against.
- **Current tree only.** History is out of scope.

## Goals

- Exact file and line for every finding from every detector.
- Path rules and allowlists apply in every detector.
- The same response shape as `/check`, so a client's parser doesn't change.
- The same security properties as `/check`: client tokens, fingerprints only for clients allowed them, redacted previews, scrubbed reasons, audit without raw values.

## Non-goals

- Fetching repositories. Atalaia never gets GitLab or git credentials; the client sends the files.
- History scanning.
- The deep read. Running the model over every line of a tree would be thousands of calls on a one-sequence model server.
- Binary files. The client filters them.

## Anti-goals

- A secret left behind on disk after a request, a crash or a kill.
- A path in the request writing outside its request's directory.
- A tree request starving push adjudication of the single model slot.

## Approaches considered

- **A. Stdin, as today, with smarter location.** Join the files on stdin; for each value a stdin detector returns, search every file and report every (file, line) where it appears. All in process memory. Fixes the five-copies problem but not path rules, misses or mislocates multi-line values unless located by byte offset, and needs separators strong enough that pair detectors can't correlate across files. **Dropped** once tmpfs was accepted.
- **B. RAM-backed directory and native directory modes. Picked.** Write the files to a private tmpfs, run `trufflehog filesystem` and `kingfisher scan <dir>`, gitleaks per file in process. Exact positions and path rules come from the detectors themselves; less custom code.
- **C. Temporary files on ordinary disk.** Same as B on a persistent filesystem. Violates the first decision.

## How it works

### Endpoint

`POST /scan/tree`, behind the same client authentication as `/check`.

- **Body:** `multipart/form-data`. One part per file. The part's `filename` is the file's repository path; its content is the file.
- **Total size** at most `server.max_body_bytes`, counted while reading (413 past it, as `/check`).
- **Part count** at most `server.tree.max_files` (proposed default 2,000). Past it, 413 with a message saying to split the request.
- **Refused with 400, the whole request:**
  - absolute paths, a `..` component, an empty component, a trailing `/`;
  - a NUL byte or any control character in a path;
  - non-UTF-8 paths;
  - duplicate paths;
  - a path whose cleaned form differs from the given form.
- **Request ID** from `X-Request-ID`, as `/check`.
- **Response:** the `/check` response shape: `verdicts[]`, `stats`, no `discoveries`. Each verdict's `file` is the repository path, `line` the 1-based line.

### The temporary directory

- Atalaia's service runs with a private RAM-backed filesystem for its scratch space, e.g. systemd `TemporaryFileSystem=/run/atalaia-tree:mode=0700,size=64M` (or `PrivateTmp=` with tmpfs and a size), not shared with other services.
- Swap off for the host or for the unit (`MemorySwapMax=0`), so tmpfs pages can't be written out.
- Core dumps off for the unit (`LimitCORE=0`).
- `server.tree.dir` names the directory; Atalaia refuses to start tree mode if it is not on tmpfs (checked with `statfs`), and says so. Tree mode is off when `server.tree.dir` is empty.
- One fresh directory per request (`os.MkdirTemp`, mode 0700), removed with `os.RemoveAll` when the request ends, on success, error, timeout and client disconnect alike.
- At startup Atalaia removes anything left in `server.tree.dir` from a previous crash.
- Files are created with `O_CREATE|O_EXCL|O_NOFOLLOW`, mode 0600; directories as needed, 0700. Every path is joined under the request directory and checked again after cleaning, so nothing resolves outside it. Nothing is ever a symlink, because nothing creates one.

### Detection

- **gitleaks** runs in process, one fragment per file, with the file's path and line 1 as its start. As today, but from the files rather than diff blocks.
- **trufflehog** runs `trufflehog filesystem <dir> --json --no-update` plus the configured verification, include and exclude flags. Its reported path is mapped back to the repository path by removing the request directory prefix; a path that doesn't start with it is dropped and counted as a detector error.
- **kingfisher**, when enabled, runs `kingfisher scan <dir> --format json` with the configured rules and confidence, mapped the same way.
- The detector timeout, the subprocess semaphore and the "every detector failed and nothing found: 503" rule are those of `/check`.
- Findings are de-duplicated by (file, line, match) as today, so the same key in five files is five findings and five verdicts with one fingerprint.

### Adjudication

- The adjudicator's context around a finding comes from the file's lines (a file index built from the request's files) instead of the diff. The short-circuits that read neighbouring lines (JDK truststore default, paired AWS key ID) read the same index.
- `llm.max_findings_per_request` applies per request, and `stats.truncated` says when it was hit. Fixture-heavy trees reach it more easily than diffs; clients should send smaller requests for trees (see Panopticon below) and split and resend a truncated one.
- Previews, reason scrubbing, fingerprints (only for clients allowed them), metrics and the audit line are those of `/check`. The audit line counts files and bytes, never paths' contents.

### Load

- Tree requests and `/check` share the one model slot. A tree request with many findings holds it for several calls.
- Proposed: `server.tree.max_inflight` (default 1) bounds concurrent tree requests, and tree requests wait behind `/check` requests in the model queue (a second priority level in the semaphore), so pushes keep their latency.

### Configuration

| Key | Default | Notes |
| --- | --- | --- |
| `server.tree.dir` | empty (tree mode off) | must be on tmpfs |
| `server.tree.max_files` | 2000 | parts per request |
| `server.tree.max_inflight` | 1 | concurrent tree requests |

`server.max_body_bytes` caps the body as for `/check`.

### Panopticon (the client)

- Its full scan sends multipart requests to `/scan/tree` instead of fake diffs to `/check`, keeping its filters (binary, over 1 MiB, submodules, UTF-16 decoded to UTF-8).
- Chunks of 1 to 2 MiB rather than 5 MiB, so a fixture-heavy chunk is less likely to hit the findings cap; a truncated response is split in two and resent once.
- No change to how it records occurrences: same verdict fields, same fingerprints.

## Testing

- Path validation: each refusal rule, and a path that tries to escape after cleaning.
- The directory is gone after success, error, timeout and a cancelled request; a leftover from a simulated crash is removed at startup.
- Refusal to start tree mode when `server.tree.dir` is not tmpfs.
- The same value in five files gives five verdicts with five locations and one fingerprint.
- A multi-line PEM key is located at its first line.
- A path allowlisted in trufflehog's config produces no trufflehog finding.
- Fingerprint gating and preview rules match `/check`'s tests.
- Integration test against the real detectors, as `/check` has.

## Left to the builder

- Exact names of config keys and error messages, within the above.
- Whether gitleaks also moves to its directory mode or stays in process per file.
- How the two-level model queue is implemented.
- The metrics for tree requests, beside the existing ones.
