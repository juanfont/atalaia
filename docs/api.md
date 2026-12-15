# Atalaia API

The contract callers integrate against. Everything Atalaia exposes is
HTTP. The interesting endpoint is `POST /check`.

Go consumers can skip the schema-redefining step: the wire types live
in [`github.com/juanfont/atalaia/apitypes`](../apitypes), a
stdlib-only public package. `import` it and decode `/check` responses
into `apitypes.CheckResponse` directly.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| POST | `/check` | Adjudicate a unified diff. Returns verdicts + stats. |
| POST | `/scan/tree` | Scan uploaded repository files in native directory mode (opt-in via `server.tree.dir`). Returns the same `CheckResponse` shape without `discoveries`. |
| POST | `/sweeps` | Upload a git bundle to scan the repository's whole history in the background (opt-in via `server.sweeps.enabled`). Returns a job ID. |
| GET | `/sweeps/{id}` | A sweep's status, and its verdicts once done. |
| DELETE | `/sweeps/{id}` | Cancel a running sweep or discard a finished one. |
| GET | `/healthz` | Liveness probe. Always 200 if the process is up. |
| GET | `/readyz` | Readiness probe. Probes the LLM, returns 200/503. |
| GET | `/version` | Atalaia, detector, LLM-model versions. |

`/metrics` is on its own listener (`observability.metrics_addr`), not the main port.

## Auth

When any token is configured, `/check` requires `Authorization: Bearer <token>`. Probes and `/version` stay open so orchestrator health-checks work without secrets.

Each caller is a named client with its own token:

- `server.clients` in the YAML lists names and capabilities. Each token comes from `ATALAIA_CLIENT_<NAME>_TOKEN` only, the name upper-cased with hyphens as underscores (`gitlab-watcher` reads `ATALAIA_CLIENT_GITLAB_WATCHER_TOKEN`). A token must be at least 32 bytes.
- `server.auth_token` (`ATALAIA_SERVER_AUTH_TOKEN`) still works. Its caller is the client `legacy`.

The client's name, never its token, goes into the request's log line and audit entry.

Who gets fingerprints: only an authenticated client declared with `fingerprints: true`, and only when a fingerprint key is configured. Every other client, `legacy` included, gets responses with no `fingerprint` field. A fingerprint client can submit a guessed value and compare its fingerprint with stored ones, so grant it only to the client that stores fingerprints. With no token configured at all, `/check` stays open and returns no fingerprints, even with a key set.

```http
POST /check HTTP/1.1
Host: atalaia.example.com
Authorization: Bearer s3cret
Content-Type: text/x-diff

<unified diff>
```

Missing or wrong token returns 401 with `WWW-Authenticate: Bearer realm="atalaia"`.

## POST /check

### Request

Two body formats. Use whichever your client speaks comfortably.

**`text/x-diff`** (recommended for raw piping):

```http
POST /check HTTP/1.1
Content-Type: text/x-diff

diff --git a/api/client.py b/api/client.py
@@ -1,3 +1,4 @@
 import requests
+TOKEN = "ghp_a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8"
 ...
```

**`application/json`** (handy when the caller already has a JSON payload):

```http
POST /check HTTP/1.1
Content-Type: application/json

{"diff": "diff --git a/api/client.py b/api/client.py\n@@ -1,3 +1,4 @@\n import requests\n+TOKEN = \"ghp_...\"\n"}
```

Also accepted: `text/plain`, `application/x-patch`, missing/blank Content-Type (treated as raw diff).

**`deep` (bool, default false)** opts into a second LLM pass that reads the diff cold and reports credentials no detector flagged. JSON callers set `"deep": true` in the body; raw-diff callers use `?deep=1` on the URL.

This is for **non-gating callers** — a webhook watcher, not a pre-commit hook. It costs an LLM call even when detectors found nothing, and takes one sequential call per window (one window per file, capped at `llm.deep_scan.max_windows`, default 48), so size your client timeout accordingly (see [deployment.md](deployment.md)). Requires `llm.deep_scan.enabled` on the server; when the operator has it off, the request still succeeds and reports `stats.deep_scan.status: "disabled"`.

**The deep read never queues and never fails the request.** It borrows LLM capacity that adjudication is not using. When the backend is busy it comes back `deferred` (nothing scanned) or `partial` (some windows scanned), the shallow `verdicts[]` are returned as a normal `200`, and `stats.deep_scan.status` says which. A busy backend degrades the deep channel; it does not invalidate the scan. See `deep_scan` under `stats`.

**Body size cap**: `server.max_body_bytes` (default 10 MiB). Larger bodies return 413.

**Diff format**: standard unified diff with `diff --git` / `--- a/path` / `+++ b/path` / `@@` headers. Atalaia walks added lines (`+`) and treats unprefixed blank lines inside a hunk as context (real-world diffs from web APIs and editors that strip trailing whitespace).

### Response

200 with `application/json` on success. The shape is fixed:

```json
{
  "request_id":  "01KRN34HMPNN6823H2676YF37A",
  "verdicts":    [ ... ],
  "discoveries": [ ... ],
  "stats":       { ... }
}
```

`discoveries[]` is present only on deep requests. It is omitted entirely otherwise, so a non-deep response is byte-identical to what previous versions returned.

#### `request_id`

Stable per call. Appears in atalaia's per-request log line, the audit log entry (when enabled), and the `X-Request-ID` response header. Use it to correlate a noisy alert back to the request that produced it.

If the caller sends an `X-Request-ID` header on the request, atalaia uses that value (validated: ≤ 128 chars, alphanumeric plus `-_.:`). Otherwise atalaia mints a fresh ULID. The chosen value always comes back on both the response header and the body field.

#### `verdicts[]`

One entry per dedup'd finding. Each verdict carries the detection trail (which scanners fired) **and** the LLM's decision.

```json
{
  "id": "78292567e712",
  "file": "api/client.py",
  "line": 2,
  "match_preview": "ghp_****q7r8",
  "verdict": "confirmed",
  "confidence": 0.95,
  "reason": "Bearer token used in API request headers.",
  "detections": [
    {
      "detector_type": "gitleaks",
      "detector_name": "github-pat",
      "rule": "github-pat",
      "verified": false
    }
  ]
}
```

Field by field:

- `id` (string) — `sha256(file + ":" + line + ":" + raw_match)[:12]`. Stable across re-runs. Use it to dedup alerts over time.
- `file`, `line` (string, int) — post-image location in the new file.
- `match_preview` (string) — redacted view of the matched value. A URL with credentials becomes `scheme://****:****@host/path?name=****`: user and password masked, path kept, every query value masked, fragment dropped. A URL without credentials becomes `scheme://<host>/****` when it has a path other than `/`, a query or a fragment, since SAS URLs and webhooks keep their secret there. The host itself is shown by the length rule below, as in `https://acct****.net/****`. A URL whose host has a colon not followed by an all-digit port gets the length rule over the whole value. A bare `scheme://host` or `scheme://host/` gets the head and tail preview below, since the host itself may be the credential. A `user:password@tcp(host)` DSN becomes `****:****@tcp(host)`. Surrounding quotes and whitespace are ignored when recognising these forms. Anything else keeps a head and tail by length in characters: under 16 it is `****` alone, from 16 to 23 `<head2>****<tail2>`, from 24 `<head4>****<tail4>`. A preview never equals the raw match. **The raw match is never in the API response**, only in the opt-in audit log with `reveal_matches: true`.
- `fingerprint` (string, optional) — a keyed HMAC of the matched value, also on each `discoveries[]` entry. It is opaque: only equal values match, and nothing can be read back from it. The same value in two places gets two `id`s and one fingerprint, so use it to track a secret across files and commits. Absent unless a fingerprint key is configured and the client is allowed fingerprints (see [Auth](#auth)).
- `verdict` (string) — `"confirmed"`, `"dismissed"`, or `"unreviewed"`. **`unreviewed`** is a finding the LLM returned no usable verdict for (it omitted it, or returned an unparseable/unknown verdict); confidence is always `0`. It is **neither confirmed nor dismissed** — do **not** alert on it as a credential, and do **not** treat it as clean. Retry the scan (the model is non-deterministic; a re-run usually returns a real verdict) or route it to a human. Rare in practice; `atalaia_llm_missing_verdict_total` counts these.
- `confidence` (float, 0-1) — model's stated confidence in the verdict. Sentinel and verified short-circuits use `1.0`; `unreviewed` gap-fills use `0.0`.
- `reason` (string, ≤ 280 chars) — one-sentence rationale from the model, or a fixed string for short-circuits and gap-fills. Any verbatim occurrence of the raw match, or of its value without surrounding quotes or whitespace, is scrubbed to its redacted preview before the reason leaves the process, so the raw secret never rides out in the explanation.
- `detections[]` — every scanner that fired on this `(file, line, match)`. A finding caught by gitleaks **and** trufflehog with `verified: true` shows both entries; that pair is the strongest pre-LLM signal and short-circuits to `confirmed: 1.0`. Detection fields:
  - `detector_type` — `gitleaks`, `trufflehog`, or `kingfisher`.
  - `detector_name` — the detector's own name for what fired (e.g. `aws`, `postgres`, `github-pat`).
  - `rule` — the rule ID. Often the same as `detector_name` for gitleaks; trufflehog usually echoes its detector name.
  - `verified` (bool) — true only when trufflehog confirmed the credential against the provider API (requires `detectors.trufflehog.verify: true`, off by default).

#### `discoveries[]`

Credentials the LLM found in the diff that **no detector flagged**. Present only on deep requests.

```json
{
  "id": "9c1f4a77b2e0",
  "file": "scripts/reindex.sh",
  "line": 4,
  "match_preview": "Tr****26",
  "kind": "credential",
  "confidence": 0.9,
  "reason": "basic-auth password embedded in a URL"
}
```

**Recall is good, not perfect.** Measured ~95% on a basic-auth password inside a URL that no gitleaks rule matches. The residual is non-determinism in the model server, not in atalaia: a logging proxy confirmed the request bytes are identical across runs, and on a miss the model returns an empty candidate list. That is a large improvement over a channel that could not report such a secret at all, but an empty `discoveries[]` is **not** proof that a diff is clean.

**This is a lower-trust channel than `verdicts[]`.** No detector corroborates a discovery. It passes three gates instead:

1. **Proposal.** The deep read reads the added lines with a recall posture and proposes values.
2. **Grounding.** The value must appear verbatim in the diff you submitted. Atalaia searches the added lines for it and derives `file` and `line` itself. A candidate it cannot locate is discarded and counted in `stats.deep_scan.ungrounded`. Fixed rules also drop references, placeholders, formatting text and shell command substitutions.
3. **Review** (`llm.deep_scan.review`, on by default). Each grounded value goes through the same default-dismiss adjudication a detector finding gets. Only confirmed values are reported. A discovery's `confidence` and `reason` are the review's.

A fabricated secret or line number cannot get through. A real string misjudged twice, once by the deep read and once by review, can. **Do not gate a merge on a discovery without a human look.**

Field notes:

- `id` uses the same `sha256(file + ":" + line + ":" + raw_match)[:12]` scheme as a verdict, so alert dedup over time works identically.
- `kind` is `"credential"` or `"private_key"`. Private key material is located by its `-----BEGIN …-----` header line, since no small model reproduces a key body verbatim.
- No `verdict` field: membership in the array is the claim. No `detections[]`: nothing detected it.
- `match_preview` is redacted exactly as a verdict's is, and `reason` is scrubbed of the raw value, with or without its surrounding quotes.

`discoveries[]` and `verdicts[]` are **disjoint**. A secret both a detector and the model find is reported once, in `verdicts[]`. The overlap check is containment on `(file, line)`, not id equality, so a detector matching the bare key and a model returning the whole assignment still collapse to one report.

#### `stats`

Per-request observability. Counts, not summaries.

```json
{
  "detectors_run": ["gitleaks", "trufflehog"],
  "raw_findings": 5,
  "after_dedup": 3,
  "confirmed": 1,
  "dismissed": 2,
  "unreviewed": 0,
  "llm_invoked": true,
  "llm_calls": 1,
  "llm_model": "google/gemma-4-E4B-it",
  "llm_latency_ms": 4321,
  "total_latency_ms": 4892,
  "unlocated": 2,
  "truncated": false,
  "deep_scan": {
    "status": "complete",
    "ran": true,
    "calls": 2,
    "windows": 2,
    "windows_scanned": 2,
    "candidates": 3,
    "discovered": 1,
    "ungrounded": 2,
    "truncated": false,
    "latency_ms": 8213
  }
}
```

- `raw_findings` is pre-dedup, `after_dedup` is what the LLM saw. The difference is multiple scanners catching the same `(file, line, match)`.
- `unlocated`, present when not zero, counts findings trufflehog and kingfisher report from removed lines and from the unchanged lines around an edit, and from no added line. They aren't reviewed or returned: what a diff removes or leaves as it was isn't something it adds, and a secret removed here was added by an earlier commit. A finding seen on no line at all, or verified live, is still returned, with an empty `file`.
- `llm_invoked: false` happens when every finding short-circuited (all verified, all sentinels) or zero findings. The response is sub-200ms in that case.
- `llm_calls > 1` means the findings were split across calls — per-finding mode for a large diff (see `llm.context_budget`) and/or batching by `llm.max_findings_per_call`. All findings are still adjudicated and returned.
- `unreviewed > 0` means some findings came back without a usable verdict (gap-filled to the `unreviewed` verdict). Retry or review them; do not read as clean. Should be near-zero in healthy operation.
- `truncated: true` means the request had more findings than `llm.max_findings_per_request` and the response only contains the first N verdicts.
- `detector_errors[]` is present only when a detector failed to complete (timeout, crash, kill). Each entry is `{"detector": "trufflehog", "error": "signal: killed"}`. Its presence on a `200` means a **partial** scan: the verdicts are real, but at least one detector did not run, so a zero-finding result is *not* an authoritative "clean". Absent the field, all detectors completed. When *every* detector fails and nothing is found, `/check` returns `503` instead of a `200` (see status codes) so the caller can't mistake an un-run scan for a clean diff.

```json
"detector_errors": [
  {"detector": "trufflehog", "error": "signal: killed (stderr: )"}
]
```

`deep_scan` is present only on deep requests. **Branch on `status`.** The shallow `verdicts[]` are valid under every status; only `complete` means the deep channel covered the whole diff, so under any other status an empty `discoveries[]` must not be read as clean.

| `status` | Meaning | `discoveries[]` |
|---|---|---|
| `complete` | Every planned window was scanned. | Authoritative for this channel. |
| `partial` | Some windows scanned, then the read stepped aside for queued adjudication work (`windows_scanned < windows`). Or review could not judge every grounded value: `reason` is `review deferred` (no free LLM slot) or `review incomplete` (no verdict for some), and `review_withheld` counts them. | Valid for what was scanned and reviewed. Withheld values are not reported. |
| `deferred` | Backend busy; no window scanned. | Absent. Re-request `deep` later, or accept the shallow result. |
| `skipped` | A selection rule excluded this diff (`reason` names it: `require_findings`, `max_added_lines`, `sample_rate`). | Absent, by policy. |
| `disabled` | The operator has `llm.deep_scan.enabled: false`. | Absent. |
| `failed` | The deep read or its review errored (`error` says why; a review error starts with `review: `). The request still succeeded. | Absent; coverage unknown. Same contract as `detector_errors[]`. |

`ran` is kept for compatibility and is true for `complete` and `partial`.

**For a watcher, the rule is:** `deferred`, `partial` and `skipped` are *not* incomplete scans. The detector-driven scan ran in full and its verdicts stand. Mark a scan incomplete only on a non-2xx, on `detector_errors[]`, or on `unreviewed > 0`. If you want deep coverage on a deferred push, re-request it when the backend is quieter; the shallow result does not need re-scanning.
- `truncated: true` means coverage stopped at `llm.deep_scan.max_windows` with added lines left unscanned. Raise the cap or split the diff.
- `windows` and `calls` are the added-line set split into scanning units, one LLM call each. Two things size them. `llm.deep_scan.window_tokens` (default 4000) caps one window, deliberately far below `llm.context_budget.input_tokens`: recall on a buried secret falls off as the window grows (measured 3/5 at ~20k tokens per window versus 5/5 at ~4k). And **a window holds at most one file**, because when one window carried two files the model would report a credential from the first and stop, never mentioning the second. Both trade extra calls for finding things; a call is roughly 200 ms. A single line longer than a window, such as a minified bundle, is cut into window-sized pieces that overlap by 256 bytes. Base64 runs of 16 KB or more (embedded images, binaries) are replaced in the windows by a marker; the detectors still scan the full diff.
- `candidates` is what the model claimed; `discovered` is what was returned in `discoveries[]`, after grounding and review; `ungrounded` is what was discarded as not present in the diff. **`ungrounded ÷ candidates` is the model's hallucination rate for this request** — the number worth alerting on across requests (`atalaia_deep_ungrounded_total` / `atalaia_deep_candidates_total`).
- `review_dismissed` counts grounded values review judged not to be credentials; `review_withheld` counts grounded values not reported because review gave no verdict or found no free slot. Both are omitted when zero. Across requests, `atalaia_deep_review_total{outcome="dismissed"}` over the sum of all outcomes is the share of deep-read output that would have been a false alarm without review.
- **These three do not add up, by design.** `candidates − discovered − ungrounded` is the remainder dropped by the filters between locating a value and reporting it: known sentinel values, bare variable names that only ever occur inside a `$VAR` / `${VAR}` reference, the same secret found in two windows, secrets a detector already reported (those belong to `verdicts[]`), and values review dismissed or withheld. A non-zero remainder is normal and healthy. It is not currently broken out per reason; ask if you want that as separate counters.

### A realistic worked example

POST a small diff with three credentials of mixed verdict quality:

```diff
diff --git a/api/client.py b/api/client.py
@@ -1,3 +1,8 @@
 import requests
+# placeholder example, replaced at deploy time
+TEST_TOKEN = "AKIAIOSFODNN7EXAMPLE"
+# real prod creds
+API_TOKEN = "ghp_a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8"
+s3 = boto3.client("s3", aws_access_key_id="AKIA5JNQXQABCDEFGHIJ", aws_secret_access_key="...")
```

Response:

```json
{
  "request_id": "01KRN34HMPNN6823H2676YF37A",
  "verdicts": [
    {
      "id": "a1b2c3d4e5f6",
      "file": "api/client.py",
      "line": 3,
      "match_preview": "AK****LE",
      "verdict": "dismissed",
      "confidence": 1.0,
      "reason": "AWS documentation sample access key",
      "detections": [
        {
          "detector_type": "gitleaks",
          "detector_name": "aws-access-token",
          "rule": "aws-access-token",
          "verified": false
        }
      ]
    },
    {
      "id": "b2c3d4e5f6a1",
      "file": "api/client.py",
      "line": 5,
      "match_preview": "ghp_****q7r8",
      "verdict": "confirmed",
      "confidence": 0.95,
      "reason": "Bearer token used directly in API client construction.",
      "detections": [
        {
          "detector_type": "gitleaks",
          "detector_name": "github-pat",
          "rule": "github-pat",
          "verified": false
        }
      ]
    },
    {
      "id": "c3d4e5f6a1b2",
      "file": "api/client.py",
      "line": 6,
      "match_preview": "AK****IJ",
      "verdict": "confirmed",
      "confidence": 0.9,
      "reason": "Matched AWS access key ID in boto3 client initialization wired to a production-named bucket.",
      "detections": [
        {
          "detector_type": "gitleaks",
          "detector_name": "aws-access-token",
          "rule": "aws-access-token",
          "verified": false
        },
        {
          "detector_type": "trufflehog",
          "detector_name": "aws",
          "rule": "aws",
          "verified": false
        }
      ]
    }
  ],
  "stats": {
    "detectors_run": ["gitleaks", "trufflehog"],
    "raw_findings": 4,
    "after_dedup": 3,
    "confirmed": 2,
    "dismissed": 1,
    "llm_invoked": true,
    "llm_calls": 1,
    "llm_model": "google/gemma-4-E4B-it",
    "llm_latency_ms": 7421,
    "total_latency_ms": 7438,
    "truncated": false
  }
}
```

What each verdict tells the caller:

- **Verdict 1**: detector said "AWS access token", LLM (well, the sentinel short-circuit) recognised `AKIAIOSFODNN7EXAMPLE` as the canonical AWS docs sample and dismissed at full confidence.
- **Verdict 2**: detector said "github-pat", LLM saw it land in a Bearer header on a real client and confirmed.
- **Verdict 3**: two detectors fired on the same line; that's why `raw_findings: 4` collapsed to `after_dedup: 3`. The merged `detections` list keeps both, so callers can see the corroboration.

The caller's typical loop, in Python:

```python
for v in resp["verdicts"]:
    if v["verdict"] != "confirmed":
        continue
    detectors = ", ".join(f"{d['detector_type']}/{d['rule']}" for d in v["detections"])
    print(f"{v['file']}:{v['line']}  {v['match_preview']}  ({detectors})  conf={v['confidence']}  {v['reason']}")
    notify_developer(v)  # or open an issue, fail the build, etc
```

In Go, via `apitypes`:

```go
import "github.com/juanfont/atalaia/apitypes"

var resp apitypes.CheckResponse
if err := json.NewDecoder(httpResp.Body).Decode(&resp); err != nil {
    return err
}
for _, v := range resp.Verdicts {
    if v.Verdict != apitypes.VerdictConfirmed {
        continue
    }
    notifyDeveloper(v)
}
```

### Status codes

| Code | When |
|---|---|
| 200 | Adjudication succeeded. Body is `CheckResponse`. A partial scan (some detector failed but findings were still produced) is still a 200; check `stats.detector_errors`. |
| 400 | Invalid body, missing diff, unsupported Content-Type. |
| 413 | Body over `server.max_body_bytes` (a body exactly at the cap is accepted). Split the diff and send the parts. Retrying the same body fails again. |
| 401 | A token is configured and the request has none, or one that matches no client. |
| 502 | LLM call failed (upstream timeout, parse error, transport error). Response body has an `{"error": "..."}` shape with the underlying message. |
| 503 | Not adjudicated, **retry with backoff**. Either the LLM queue is full (`llm.queue_max` reached), or the scan was inconclusive — every detector failed and nothing was found, so atalaia fails closed rather than return a false "clean". |

Errors all return `application/json` `{"error": "..."}`.

A `503` means the diff was **not** scanned. Treat it as retryable, never
as clean: retry with backoff, and alert if it persists. This is the
mirror of the partial-scan case above — a `200` with `detector_errors`
gives you real verdicts plus a coverage caveat; a `503` gives you
nothing and must be retried.

### False-positive prevention

The whole point of Atalaia is that the LLM removes noise the regex
detectors would otherwise dump on a developer. That removal is already
in the response: there's no separate endpoint or field to enable. A
**dismissed** verdict is a prevented false positive. The consumer can
surface this directly.

What you have to work with:

- `stats.dismissed` is the count of prevented false positives for this
  request. `stats.confirmed` is what actually needs a human.
- Each dismissed verdict in `verdicts[]` carries the full story: which
  detector fired (`detections[].detector_type` / `rule`), what the
  scanner thought it found, and why the LLM dismissed it (`reason`,
  `confidence`).

So "we prevented N false positives, here's what they were" is a filter
over the response you already have.

**Go**, using the [`apitypes`](../apitypes) package:

```go
import "github.com/juanfont/atalaia/apitypes"

type Prevented struct {
    File     string
    Line     int
    Detector string // e.g. "gitleaks/aws-access-token"
    Reason   string // the LLM's rationale
}

func preventedFalsePositives(resp apitypes.CheckResponse) []Prevented {
    var out []Prevented
    for _, v := range resp.Verdicts {
        if v.Verdict != apitypes.VerdictDismissed {
            continue
        }
        det := ""
        if len(v.Detections) > 0 {
            det = v.Detections[0].DetectorType + "/" + v.Detections[0].Rule
        }
        out = append(out, Prevented{
            File: v.File, Line: v.Line, Detector: det, Reason: v.Reason,
        })
    }
    return out
}

// In the watcher:
prevented := preventedFalsePositives(resp)
if len(prevented) > 0 {
    log.Printf("atalaia prevented %d false positive(s) on commit %s", len(prevented), sha)
    for _, p := range prevented {
        log.Printf("  %s:%d  %s  (%s)", p.File, p.Line, p.Detector, p.Reason)
    }
}
```

`resp.Stats.Dismissed` equals `len(prevented)`; use whichever reads
better at the call site.

**Python**:

```python
prevented = [v for v in resp["verdicts"] if v["verdict"] == "dismissed"]
if prevented:
    print(f"atalaia prevented {len(prevented)} false positive(s)")
    for v in prevented:
        det = v["detections"][0]
        print(f"  {v['file']}:{v['line']}  "
              f"{det['detector_type']}/{det['rule']}  "
              f"({v['reason']})")
```

#### Surfacing it to developers

How loud to be is a policy decision that lives in the consumer, not
Atalaia. Common shapes:

- **Silent win, counted.** Don't notify per-dismissal; just track
  `stats.dismissed` over time. The `atalaia_verdicts_total{verdict="dismissed"}`
  Prometheus counter already supports a "noise removed" dashboard with
  no consumer code at all.
- **Footnote on the confirmed alert.** When you notify a developer
  about a confirmed finding, append "Atalaia also dismissed N
  likely-false-positive matches in this diff" so they trust the filter.
- **Audit trail only.** Write dismissals to your own store keyed on the
  stable `id` (`sha256(file:line:match)[:12]`) so you can later answer
  "did we ever see this string and decide it was fine?" without
  re-running.

A dismissed verdict is not a guarantee. The LLM can be wrong, and the
`reason` / `confidence` fields are there so the consumer can choose how
much to trust a given dismissal. A common rule: surface dismissals with
`confidence < 0.7` for spot-checking, swallow the rest.

## POST /scan/tree

Opt-in whole-tree scanning for callers that want exact file and line positions and native detector path allowlists across a repository's current files. Enabled when `server.tree.dir` is set to a tmpfs directory (Atalaia refuses to start tree mode on a persistent filesystem and cleans leftovers at startup). Behind the same client authentication and fingerprint gating as `/check`.

### Request

`Content-Type: multipart/form-data`. One part per file. Each part's `Content-Disposition` `filename` is the repository-relative path (slash-separated) and its body is the file's contents.

Limits and validation:

- Total body size is capped by `server.max_body_bytes` (413 past the cap).
- Part count is capped by `server.tree.max_files` (default 2,000; 413 past the cap, split the request).
- Concurrent tree requests are bounded by `server.tree.max_inflight` (default 1), and tree adjudication waits behind `/check` in the LLM queue so pushes keep their latency.
- Each detector gets `server.tree.detect_timeout` (default 60s) per tree, not the diff-sized `detectors.parallel_timeout`.
- trufflehog skips paths matching `detectors.trufflehog.exclude_paths`, a file of newline-separated regexes. The regexes see the absolute path under the request directory, so anchor on `/`, not `^`: `(^|/)fixtures/`.
- The whole request is rejected with 400 if any path is empty, absolute, contains `.` or `..`, has an empty segment or trailing `/`, contains a NUL or control character, is not valid UTF-8, is not clean, duplicates another path, collides with a parent directory, has a `.git` component (any case), is longer than 1,024 bytes, or has more than 64 components. `.git` content is refused because it would make the scratch directory a repository whose metadata the detectors would read.
- A request whose paths would create more than 10,000 directories is refused with 413.
- `X-Request-ID` is accepted and echoed the same way as `/check`.

### Response

Same `apitypes.CheckResponse` JSON shape as `/check`, without `discoveries[]` or `stats.deep_scan`. Each verdict's `file` is the repository path and `line` is its 1-based line number (first line for multi-line keys).

## History sweeps (`/sweeps`)

Opt-in scanning of a repository's whole history, for a one-time sweep
when a repository is brought under Atalaia and for periodic re-sweeps
as rules and models improve. `/check` covers new pushes; a sweep covers
everything before them. Enabled with `server.sweeps.enabled`; see
[deployment](deployment.md#history-sweeps-sweeps) for the volume it
needs.

Only clients with `sweeps: true` may call these endpoints (403
otherwise). A sweep is visible only to the client that created it:
another client gets 404, the same as for an unknown ID.

### POST /sweeps

Body: a git bundle of the whole repository, `Content-Type:
application/x-git-bundle` (415 otherwise).

```bash
git -C repo bundle create - --all |
  curl -sS --data-binary @- \
    -H 'Content-Type: application/x-git-bundle' \
    -H "Authorization: Bearer $ATALAIA_CLIENT_PORTAL_TOKEN" \
    https://atalaia.internal/sweeps
```

```json
{"sweep_id": "9f2c0e7d4a1b3c5e8f6a2d4b7c9e1f30", "status": "queued", "progress": {"commits_total": 0, "commits_done": 0, "findings": 0}}
```

| Status | When |
|---|---|
| 202 | Queued. Poll `GET /sweeps/{id}`. |
| 400 | Not a bundle, or a partial bundle (create it with `--all`, from a full clone: a shallow clone has no full history). |
| 413 | Over `server.sweeps.max_bundle_bytes` (default 4 GiB). |
| 415 | Wrong `Content-Type`. |
| 503 | `server.sweeps.queue_max` sweeps already waiting, or not enough room on the sweep volume. Has `Retry-After: 60`. |

### GET /sweeps/{id}

Poll every 30 seconds or so. `status` is `queued`, `running`, `done`,
`failed` or `canceled`. `progress` counts commits scanned for secrets;
it reaches `commits_total` before the model review finishes.

When `done`:

```json
{
  "sweep_id": "9f2c0e7d4a1b3c5e8f6a2d4b7c9e1f30",
  "status": "done",
  "progress": {"commits_total": 1840, "commits_done": 1840, "findings": 2},
  "verdicts": [
    {
      "id": "3b6f0c1d9a24",
      "file": "config/database.yml",
      "line": 12,
      "match_preview": "pos...@db.internal.example",
      "verdict": "confirmed",
      "confidence": 0.93,
      "reason": "Production database URL with an inline password.",
      "detections": [{"detector_type": "trufflehog", "detector_name": "Postgres", "rule": "Postgres", "verified": false}],
      "fingerprint": "v1:4ad2...",
      "commit": "5d1e2c4f8a9b0c3d6e7f1a2b4c5d6e8f9a0b1c2d",
      "committed_at": "2023-04-18T09:12:44Z",
      "in_head": false
    }
  ],
  "stats": {"commits_walked": 1840, "commits_skipped": 3, "merges": 211, "refs_used": 42, "refs_skipped": 0, "unlocated": 0, "findings": 2, "reviewed": 2, "unreviewed": 0, "llm_calls": 2, "llm_ms": 4120, "truncated": false}
}
```

Each verdict is one secret, reported once, at the commit that first
added it, whatever later commits copied or moved it. The fields of a
`/check` verdict apply, plus:

- `commit`, `committed_at`: the introducing commit and its committer
  time.
- `in_head`: `true` when the value is still in the bundle's `HEAD`
  tree (delete it, then rotate), `false` when it is only in history
  (rotate, and rewrite history if it must go). Absent when unknown: the
  bundle had no `HEAD`, or a `HEAD` file was too large to search
  (`stats.head_incomplete`).
- `verdict` is `unreviewed` when the model did not judge it: its call
  failed after retries, its commit's diff was unavailable, or it came
  after `server.sweeps.max_findings` (`stats.truncated`). Treat as
  confirmed until reviewed.
- `fingerprint` only for clients with `fingerprints: true`. It matches
  the `/check` fingerprint of the same value, so a portal can match
  sweeps against each other and against pushes.

`stats` also reports what was not covered:

- `commits_skipped`: commits over `server.sweeps.max_commit_diff_bytes`
  (vendored or generated dumps). Not scanned by detectors, though a
  value found elsewhere is still traced back into them.
- `unscanned_commits`: `{commit, detector}` pairs a detector failed on
  even alone, or commits that could not be read (`detector:
  "history"`).
- `unlocated`: findings a detector reported that could not be tied to
  a line any commit added. Dropped.

When `failed`, `error` says why and `stats` holds what was counted.
A sweep fails past `server.sweeps.max_commits`, after
`server.sweeps.max_runtime` (default 24h), or when the model stays
unreachable for `server.sweeps.llm_outage_max` (default 30m).

Results are kept for 10 minutes after the first `GET` that sees the
sweep finished, and never more than 24 hours. Sweeps live in memory: after
an Atalaia restart `GET` returns 404 and the sweep must be submitted
again.

### DELETE /sweeps/{id}

204 on success. A running sweep stops and its repository data is
deleted; a finished one is discarded.

### What sweeps cost

Detectors run over every commit's added lines, in batches. The model
reviews only one finding per distinct secret, with the introducing
commit's diff as context, and only while no `/check` or `/scan/tree`
request is waiting for it, one call at a time. A push check waits at
most for one sweep call already running, and sweep prompts are capped
by `server.sweeps.max_prompt_tokens` to keep that short.

## GET /healthz

Liveness. Returns 200 as long as the process is up. **Never** returns 503. Use this for restart loops.

```json
{"status": "ok", "llm_reachable": true}
```

The `llm_reachable: true` is a backwards-compat field, not the real readiness signal; see `/readyz`.

## GET /readyz

Readiness. Returns 200/503 based on a cached LLM-reachability state that a background goroutine refreshes every `llm.healthcheck_interval` (default 30 s). The cache means a busy load balancer can't turn /readyz into an LLM DoS amplifier; the staleness check inside the watcher means a wedged poller fails closed to "not ready" instead of serving stale "ready" answers (threshold is 3× the interval). Use this for load-balancer health and orchestrator readiness gates. A `/readyz=503` should take the pod out of rotation but **not** restart it.

200:
```json
{"status": "ready", "llm_reachable": true}
```

503:
```json
{"status": "not_ready", "llm_reachable": false}
```

## GET /version

```json
{
  "atalaia": "0.1.0",
  "llm_model": "google/gemma-4-E4B-it",
  "prompt": "gemma4:8116c54e48f5",
  "prompt_deep": "gemma4_deep:2f91ac4de017",
  "gitleaks": "unknown",
  "trufflehog": "unknown",
  "kingfisher": "unknown"
}
```

`prompt` is the loaded prompt's `profile:hash` fingerprint. It changes whenever the on-disk template (`prompts/<profile>_{system,user}.tmpl`) changes, so you can confirm the live prompt matches the release — a deploy that updates the binary but not the `prompts/` directory shows a stale hash here while silently running the old prompt.

`prompt_deep` is the same fingerprint for the deep-scan templates (`prompts/<deep_profile>_{system,user}.tmpl`). It is omitted when deep scan is disabled. Without it, a deploy that updated the binary but not the deep templates would be invisible.

Detector versions are currently reported as `unknown`; follow-up item.

## Integration patterns

`docs/deployment.md` covers the three common shapes (pre-commit hook, CI gate, source-host webhook watcher) with worked GitLab examples. The API contract above is the same regardless of which caller you use.
