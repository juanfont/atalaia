# Deploying Atalaia

How to stand Atalaia up, put it on a network, and wire it into a source host. Worked example: GitLab. GitHub Enterprise, Bitbucket, Gitea look almost identical.

For the HTTP contract (request shapes, response anatomy, error codes), see [api.md](api.md). This doc covers everything around it.

## Pieces

Three moving parts:

1. **An LLM serving an OpenAI-compatible API.** Default: [vLLM](https://docs.vllm.ai). Evaluated setups: Gemma 4 E4B on a 10 to 20 GB GPU, or [Qwen4-35B-A3B on a 40 GiB GPU](#qwen4-35b-a3b-on-a-40-gib-gpu). Anything that speaks `/v1/chat/completions` works (Ollama, llama.cpp's `llama-server`, mistral.rs, TGI, SGLang).
2. **Atalaia itself.** One Go binary, sibling process to the LLM. Holds nothing on disk between requests.
3. **A caller.** Event-driven watcher (webhook → fetch diff → POST), pre-commit hook, or CI gate.

Same host (loopback), private VLAN, or tailnet. Pick one.

## Where to run Atalaia

### 1. systemd unit

The reference shape. One binary, system user, hardened service unit.

```ini
# /etc/systemd/system/atalaia.service
[Unit]
Description=Atalaia secret-scanning service
After=network.target
Wants=vllm.service

[Service]
Type=exec
User=atalaia
Group=atalaia
EnvironmentFile=-/etc/atalaia/atalaia.env   # ATALAIA_SERVER_AUTH_TOKEN etc.
ExecStart=/usr/local/bin/atalaia serve --config /etc/atalaia/atalaia.yaml
Restart=on-failure
RestartSec=5

NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadOnlyPaths=/etc/atalaia
ReadWritePaths=/var/lib/atalaia

[Install]
WantedBy=multi-user.target
```

Secrets (`ATALAIA_CLIENT_<NAME>_TOKEN`, `ATALAIA_SERVER_AUTH_TOKEN`, `ATALAIA_TAILSCALE_AUTH_KEY`, `ATALAIA_FINGERPRINT_KEY`) go in `/etc/atalaia/atalaia.env` (mode `0600`), pulled in via `EnvironmentFile=`. Keep them out of the YAML.

Generate the fingerprint key once, for example with `openssl rand -base64 48`. It must be at least 32 bytes and identical across restarts and replicas. Clients dedupe on the fingerprint, so a new key makes every known secret look new. To rotate, bump `fingerprint.version` and accept that dedup starts over. A client allowed fingerprints can learn the fingerprint of any value it submits, and so test a guess against fingerprints stored elsewhere. Give each caller its own client and grant `fingerprints: true` only to the one that stores them. That client's token protects stored fingerprints too. Without such a client, fingerprints are off even with a key set, and Atalaia warns at startup.

vLLM is a sibling `vllm.service`.

### Tree scan mode (`/scan/tree`)

Off by default. Turning it on puts whole files holding secrets into
memory-backed scratch space, so the unit must keep that space off disk:

```ini
# additions to [Service] in atalaia.service
TemporaryFileSystem=/run/atalaia-tree:mode=0700,size=64M
MemorySwapMax=0     # tmpfs pages must never reach swap
LimitCORE=0         # no core dump of a process holding secrets
```

```yaml
server:
  tree:
    dir: /run/atalaia-tree
```

- **All three settings are required.** Atalaia checks that `server.tree.dir` is tmpfs and refuses to start otherwise. It cannot check swap or core dumps itself. Without `MemorySwapMax=0`, tmpfs pages can be swapped to disk under memory pressure. Without `LimitCORE=0`, a crash can write the process memory, files included, to disk. Disabling swap host-wide also works.
- **Size the tmpfs for `max_inflight × max_body_bytes`.** Each request writes its files there and deletes them as soon as the detectors finish. 64M covers the default 10 MiB body several times over.
- **The process holds each request twice in RAM**: the tmpfs copy for the subprocess detectors and an in-memory copy for gitleaks and adjudication. Budget `MemoryMax` accordingly.
- **Path allowlist for trufflehog:** `detectors.trufflehog.exclude_paths: /etc/atalaia/trufflehog-exclude.txt`, newline-separated regexes. Do not put `--exclude-paths` in `extra_args`: those reach `/check`'s `trufflehog stdin` too, which rejects the flag and fails every scan.
- **`server.tree.detect_timeout` (default 60s)** bounds each detector per tree. A 2,000-file, 10 MiB tree took gitleaks 7.6s with the aggressive rules on 16 idle cores, and trufflehog 2.3s. The 10s `detectors.parallel_timeout` sized for diffs would cut it close on a busy host.
- **`server.write_timeout` covers the whole request**, LLM included. A tree with many findings runs one model batch at a time, behind every `/check`. Raise `write_timeout` if trees routinely come back as broken connections.

### History sweeps (`/sweeps`)

Off by default. A sweep holds a whole repository, packed, on disk for
as long as it runs: too big for memory. Atalaia deletes each job's
directory when the job ends, and wipes the sweep directory at startup.
What it cannot do is erase deleted blocks, or protect data left behind
by a power cut. So put the sweep directory on a dedicated disk,
encrypted with a fresh random key at every boot, the way encrypted
swap is set up: nothing written there can be read after a reboot.

```
# /etc/crypttab
atalaia-sweeps  /dev/disk/by-id/<sweep-disk>  /dev/urandom  plain,cipher=aes-xts-plain64,size=512,tmp=ext4

# /etc/fstab
/dev/mapper/atalaia-sweeps  /var/lib/atalaia/sweeps  ext4  defaults,nodev,nosuid,noexec  0  0

# /etc/tmpfiles.d/atalaia-sweeps.conf: the volume is formatted at every
# boot, so its root comes back owned by root.
z /var/lib/atalaia/sweeps 0700 atalaia atalaia -
```

```ini
# additions to [Unit] in atalaia.service
RequiresMountsFor=/var/lib/atalaia/sweeps
```

```yaml
server:
  sweeps:
    enabled: true
    dir: /var/lib/atalaia/sweeps
  clients:
    - name: portal              # ATALAIA_CLIENT_PORTAL_TOKEN
      fingerprints: true
      sweeps: true
```

- **The crypttab line follows `crypttab(5)`**: `plain` with a key from
  `/dev/urandom` and `tmp=ext4` formats a new ext4 filesystem on every
  boot; `size=512` makes AES-XTS use AES-256. It has not yet been
  tried on the production host. After the first boot with it, check
  `lsblk -f` shows `atalaia-sweeps` as `crypt` with ext4 on it,
  mounted at `/var/lib/atalaia/sweeps`, mode 0700, owned by atalaia.
- **Atalaia checks the directory at startup**: it must exist, be owned
  by the service user and be mode 0700, or Atalaia refuses to start.
  It cannot check encryption; that is this setup's job.
  `ReadWritePaths=/var/lib/atalaia` in the unit above already covers it.
- **Size the disk for the queue.** At most `max_running + queue_max`
  bundles are on the volume at once (default 3), each up to
  `max_bundle_bytes` (default 4 GiB), and a running job's index is
  about the size of its bundle. Atalaia refuses an upload with 503
  unless the volume has room for it on top of uploads in flight and
  queued jobs, plus `min_free_bytes` (default 10 GiB). 50 GB covers the
  defaults.
- **Measured sizes**: see the table in
  [the sweep design](superpowers/specs/2026-12-09-history-sweep-design.md#storage).
- **Uploads get `server.sweeps.upload_timeout` (default 30m)** in place
  of `server.read_timeout` and `write_timeout`, which are sized for
  diffs. A reverse proxy in front needs a matching body timeout and
  `max_bundle_bytes` body limit.
- **Sweeps use the model only when nothing else wants it**, one call at
  a time, so `/check` keeps its latency. A large history can still take
  hours. `server.sweeps.max_runtime` (default 24h) bounds it.
- **The bundle must be complete**: `git bundle create - --all` from a
  full clone. CI clones are shallow by default (`GIT_DEPTH`); set
  `GIT_DEPTH: 0` for a sweep job. A bundle with prerequisite commits
  is refused.

### Kingfisher

Optional third detector (`detectors.enabled: [..., kingfisher]`), written
against kingfisher 2.22.0. Three things to get right:

- **`tmp_dir` must be tmpfs.** kingfisher copies stdin to a temporary file
  before scanning it, so every diff would land on disk. Atalaia sets its
  `TMPDIR` to `detectors.kingfisher.tmp_dir` (default `/dev/shm`) and
  refuses to start unless that is tmpfs. The same swap caveat as tree mode
  applies: `MemorySwapMax=0`.
- **Give it a usable rule cache.** Compiling kingfisher's ~600 rules takes
  about 10s, longer than `detectors.parallel_timeout`. With a cache a scan
  takes well under a second. kingfisher only uses a cache directory owned
  by the service user with no directory in its path writable by group or
  others, and it is ignored silently otherwise. The default is
  `$HOME/.cache/kingfisher`, so the service user's home must be writable
  (`ReadWritePaths=`) and owner-only, or set
  `detectors.kingfisher.rule_cache_dir` to such a directory, for example
  `/var/lib/atalaia/kingfisher-cache` (mode 0700). Atalaia warms the cache
  at startup and logs `kingfisher rule cache warm`, or a warning when
  kingfisher refused the directory.
- **It stays offline by default.** Atalaia always passes
  `--no-update-check` and passes `--no-validate` unless
  `detectors.kingfisher.validate: true`.

### 2. Container

`docker pull ghcr.io/juanfont/atalaia:latest`. Bundles pinned `trufflehog` and `kingfisher`, runs as uid 65532, prompts at `/etc/atalaia/prompts/`.

LLM on the host:

```sh
docker run --rm --name atalaia -p 8080:8080 \
  -e ATALAIA_LLM_ENDPOINT=http://host.docker.internal:8000/v1 \
  -e ATALAIA_LLM_MODEL=google/gemma-4-E4B-it \
  -e ATALAIA_SERVER_AUTH_TOKEN="$ATALAIA_TOKEN" \
  ghcr.io/juanfont/atalaia:latest
```

Custom detector configs bind-mounted:

```sh
docker run --rm -p 8080:8080 \
  -v "$PWD/atalaia.yaml:/etc/atalaia/atalaia.yaml:ro" \
  -v "$PWD/gitleaks.toml:/etc/atalaia/gitleaks.toml:ro" \
  -e ATALAIA_SERVER_AUTH_TOKEN="$ATALAIA_TOKEN" \
  ghcr.io/juanfont/atalaia:latest
```

## Qwen4-35B-A3B on a 40 GiB GPU

Qwen4-35B-A3B beat Gemma 4 26B-A4B on the frozen holdout with the same
prompts: 28/32 cases against 25/32, 26/32 credentials found against 21/32.
See the [comparison](../internal/integration/testdata/QWEN4-2026-12-08.md).
It fits one 40 GiB H100, with almost no room to spare:

```sh
# vLLM nightly: no release supports qwen4_moe on cu130 yet.
uv venv --python 3.12 /opt/vllm/venv-nightly
VIRTUAL_ENV=/opt/vllm/venv-nightly uv pip install -U vllm \
    --torch-backend=auto --extra-index-url https://wheels.vllm.ai/nightly

VLLM_SPARSE_INDEXER_MAX_LOGITS_MB=64 \
VLLM_ENGINE_READY_TIMEOUT_S=3600 \
/opt/vllm/venv-nightly/bin/vllm serve Qwen/Qwen4-35B-A3B-FP8 \
    --trust-remote-code --language-model-only \
    --enable-auto-tool-choice --tool-call-parser qwen4 --reasoning-parser qwen4 \
    --kv-cache-dtype fp8 --attention-config.indexer_kv_dtype fp8 \
    --max-model-len 114688 --max-num-seqs 1 --max-num-batched-tokens 4096 \
    --gpu-memory-utilization 0.955 \
    --enable-prefix-caching --disable-flashinfer-autotune \
    --host 127.0.0.1 --port 8000
```

```yaml
llm:
  model: Qwen/Qwen4-35B-A3B-FP8
  max_inflight: 1          # matches --max-num-seqs 1
  enable_thinking: true
  thinking_token_budget: 2048
```

- **`VLLM_SPARSE_INDEXER_MAX_LOGITS_MB=64` is required.** The sparse-attention
  indexer allocates a 512 MiB prefill workspace that vLLM's memory profiling
  does not count. Without the cap, the first real request runs out of memory
  and kills the engine.
- **The weights need 35.4 GiB on the GPU.** The 20.5 GB n-gram table stays
  in host RAM, so keep about 25 GB of RAM free.
- **Memory decides the context.** One sequence at a time leaves 129,867
  tokens of KV cache, enough for a 114,688-token context. Two sequences
  with 8192 batched tokens do not fit a 32K context. Read vLLM's
  `GPU KV cache size` line after any change.
- **0.955 is the most memory the vGPU allows.** A vGPU holds about
  1.6 GiB before vLLM starts, and vLLM refuses a utilisation above what is free.
- **No MTP speculative decoding.** The upstream recipe enables it. On 40 GiB
  there is no memory left for it.
- **Cold start takes 4 to 5 minutes.** `/readyz` is 503 until the model answers.
- **Prompts.** The `gemma4_source` profiles work as they are. A Qwen-specific
  profile has not been tuned.

## Model thinking mode

For the evaluated Gemma 4 and Qwen4 deployments, enable thinking explicitly:

```yaml
llm:
  enable_thinking: true
```

This requires a backend supporting `chat_template_kwargs.enable_thinking`.
`false` disables thinking; omitting the option preserves the backend's default.
The environment override is `ATALAIA_LLM_ENABLE_THINKING`. This applies to both
adjudication and deep scan. Configuring a reasoning parser on the model server
alone does not select thinking mode.

The [quality comparison](../internal/integration/testdata/ROUND3.md) found
thinking on improved the existing 80-case challenge set from 65/80 to 72/80
with the retained prompts. Expected credential locations found improved from
37/40 to 38/40; clean negatives improved from 29/40 to 34/40. Both modes passed
175/176 original cases, with different failures. Latency did not select the mode.

The round-four source-selection profile improves that result. It passed all
32 fresh cases in both runs, while the retained and round-three profiles passed
24/32 and 25/32 cases in both runs. These are synthetic challenges, not production
precision or recall estimates. See [the comparison](../internal/integration/testdata/ROUND4-CONTINUATION.md).

Thinking uses the same configured output-token budget and per-call deadline.
Size caller and proxy timeouts for the selected mode and your own diffs.
Omitting the option still leaves the production default unchanged; apply the
explicit override when adopting this recommendation.


### Opt-in source-literal selection

For the evaluated Gemma deployment, the recommended opt-in pair is
`gemma4_source` and `gemma4_source_deep`, with thinking and source selection
enabled. This requires Atalaia v0.8.0 or later. Install the matching templates
from `prompts/` and merge these settings
into your existing config. The profile definitions are also in `config.example.yaml`.

```yaml
llm:
  profile: gemma4_source
  enable_thinking: true
  use_tools: true
  request_timeout: 120s
  context_budget:
    input_tokens: 24000
    output_tokens: 4096
  deep_scan:
    enabled: true
    profile: gemma4_source_deep
    source_literals: true
    review: true
    window_tokens: 4000
    max_windows: 48
  profiles:
    gemma4_source:
      system_template: /etc/atalaia/prompts/gemma4_source_system.tmpl
      user_template: /etc/atalaia/prompts/gemma4_source_user.tmpl
      response_format: json_schema
    gemma4_source_deep:
      system_template: /etc/atalaia/prompts/gemma4_source_deep_system.tmpl
      user_template: /etc/atalaia/prompts/gemma4_source_deep_user.tmpl
      response_format: json_schema
```

Source selection lets the model choose IDs for escaped literals already present
in the current window. IDs resolve to unchanged source bytes before the existing
grounding and redaction checks. Unknown IDs and conflicting values fail. Catalog
membership does not make a value a credential; the model still classifies its role.

Catalogs are bounded and local to each window. If the enhanced prompt and tool
schema exceed the configured input estimate, the catalog is omitted and the full
original window remains available. `source_literals` defaults to `false`, and
the original `gemma4` profiles remain the defaults. Source IDs are internal;
the public HTTP response is unchanged.

The fresh comparison passed 64/64 requests, including all 32 credential expectations
and all 32 negative scans. The development corpus still has three failures and
an earlier targeted repeat exposed an unstable mock-scope judgment. Treat this as
a measured improvement, not a guarantee. The deployment itself has not been changed.
See [the design](superpowers/specs/2026-09-16-source-literal-selection.md) for bounds
and failure handling.

## Network posture

### Reverse proxy + TLS (recommended default)

Bind Atalaia to `127.0.0.1:8080`, terminate TLS at caddy/nginx/envoy on `:443`. The reverse proxy handles certs, rate limits, and IP-level access controls. Bearer token (`server.auth_token`) is defence in depth.

```caddy
atalaia.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

### Tailscale-only

`tailscale.enabled: true`, `tailscale.listen_only: true` joins Atalaia to a Tailscale or Headscale tailnet. Host port stays unbound. Only tailnet nodes allowed by ACL reach `/check`. The tailnet is already encrypted, no TLS terminator needed.

Tag the Atalaia node (`tag:atalaia`) and the caller (`tag:webhook-watcher`). Grant `tag:webhook-watcher → tag:atalaia:8080`.

### Probes

- `/healthz`, liveness. Always 200 if the process is up. Use this for restart loops.
- `/readyz`, readiness. Probes the LLM, returns 200/503. Use this for load-balancer health and orchestrator readiness gates.
- `/metrics`, Prometheus surface on a separate listener (`observability.metrics_addr`).

### Auth

Any configured token turns on bearer-token auth on `/check`. Probes and `/version` stay open so orchestrators don't need the secret.

Declare one client per caller under `server.clients` and give each its own token in the environment:

```yaml
server:
  clients:
    - name: panopticon
      fingerprints: true
    - name: gitlab-watcher
    - name: ci
```

```sh
# /etc/atalaia/atalaia.env, mode 0600
ATALAIA_CLIENT_PANOPTICON_TOKEN=...
ATALAIA_CLIENT_GITLAB_WATCHER_TOKEN=...
ATALAIA_CLIENT_CI_TOKEN=...
```

Generate each token with, for example, `openssl rand -base64 32`. Startup refuses a declared client without a token or with one under 32 bytes, a token in the YAML, a repeated name and two callers sharing a token. Logs and audit entries name the client. `ATALAIA_SERVER_AUTH_TOKEN` still works as the client `legacy`, without fingerprints, and only warns at startup when it is under 32 bytes: move callers off it one at a time.

```http
POST /check HTTP/1.1
Authorization: Bearer <token>
Content-Type: text/x-diff

<unified diff>
```

## Calling Atalaia

### Pre-commit hook

Block the commit when Atalaia returns at least one `confirmed` verdict.

```sh
#!/usr/bin/env bash
# .git/hooks/pre-commit  (or a managed-hook framework like lefthook)
set -e

DIFF=$(git diff --staged)
[ -z "$DIFF" ] && exit 0

RESP=$(printf '%s' "$DIFF" | curl -fsS \
    -H "Authorization: Bearer $ATALAIA_TOKEN" \
    -H 'Content-Type: text/x-diff' \
    --data-binary @- \
    "$ATALAIA_URL/check")

CONFIRMED=$(printf '%s' "$RESP" | jq -r '.stats.confirmed')
if [ "$CONFIRMED" -gt 0 ]; then
    printf '%s' "$RESP" | jq -r '.verdicts[] | select(.verdict=="confirmed") | "\(.file):\(.line)  \(.match_preview)  \(.reason)"'
    echo "atalaia: $CONFIRMED confirmed secret(s) in staged diff. Commit blocked."
    exit 1
fi
```

### CI gate

Same shape on the CI side. Diff merge-base..HEAD, POST, fail on any `confirmed`.

```yaml
# GitLab CI snippet
secret-scan:
  image: alpine:3
  before_script:
    - apk add --no-cache git curl jq
  script:
    - git fetch origin "$CI_MERGE_REQUEST_TARGET_BRANCH_NAME"
    - DIFF=$(git diff "origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME...HEAD")
    - |
        RESP=$(printf '%s' "$DIFF" | curl -fsS \
            -H "Authorization: Bearer $ATALAIA_TOKEN" \
            -H 'Content-Type: text/x-diff' \
            --data-binary @- "$ATALAIA_URL/check")
        echo "$RESP" | jq .
        test "$(echo "$RESP" | jq -r '.stats.confirmed')" = "0"
```

Both snippets use `curl -f`, so a `503` (Atalaia busy or a scan it couldn't complete) exits non-zero and **fails closed** — the commit/pipeline is blocked, not waved through. That's deliberate: an un-adjudicated diff must not pass as clean. If you'd rather retry transient 503s before blocking, wrap the `curl` in a short retry loop; just don't downgrade the failure to success.

## GitLab webhook integration (worked example)

A small watcher service subscribes to GitLab push events, fetches each commit's diff, hands it to Atalaia, acts on `confirmed` verdicts.

### Architecture

```
GitLab ── push hook ──►  watcher (your service)
                            │
                            ├─ fetch commit diff via GitLab API
                            ├─ POST /check                       ─► Atalaia
                            │   diff bytes                          (filters with LLM)
                            ├─ for each "confirmed" verdict:
                            │    open issue / email author /
                            │    Slack ping / block merge
                            └─ ack to GitLab (under the 10s timeout)
```

Atalaia is stateless. The *watcher* is where you put policy:

- which projects to scan
- who to notify
- whether to block the MR
- how to deduplicate alerts over time

### Configuring GitLab

In **Admin Area → System Hooks** (or per-project **Settings → Webhooks**) add a hook:

- **URL**: `https://watcher.example.com/gitlab/push`
- **Trigger**: Push events
- **Secret token**: a long random string (verify in the handler)
- **SSL verification**: enabled

GitLab sends `application/json` push payloads and expects a 200 within ~10 seconds. Anything slower trips the retry queue. The watcher must **ACK immediately and adjudicate asynchronously**. Atalaia + the LLM can easily exceed 10s.

### Watcher (compact Go sketch)

```go
package main

import (
    "bytes"
    "context"
    "crypto/hmac"
    "crypto/sha256"
    "encoding/json"
    "fmt"
    "io"
    "net/http"
    "os"
    "strings"
    "time"

    gitlab "github.com/xanzy/go-gitlab"
)

type pushEvent struct {
    ProjectID int `json:"project_id"`
    Commits   []struct {
        ID string `json:"id"`
    } `json:"commits"`
}

type verdict struct {
    ID           string  `json:"id"`
    File         string  `json:"file"`
    Line         int     `json:"line"`
    MatchPreview string  `json:"match_preview"`
    Verdict      string  `json:"verdict"`
    Confidence   float64 `json:"confidence"`
    Reason       string  `json:"reason"`
}

type detectorError struct {
    Detector string `json:"detector"`
    Error    string `json:"error"`
}

type stats struct {
    DetectorErrors []detectorError `json:"detector_errors,omitempty"`
    Truncated      bool            `json:"truncated"`
}

type checkResponse struct {
    RequestID string    `json:"request_id"`
    Verdicts  []verdict `json:"verdicts"`
    Stats     stats     `json:"stats"`
}

// errRetryable marks a transient Atalaia response (503): queue full, or
// a scan that could not complete. The commit was NOT adjudicated, so it
// must be retried — never treated as clean.
var errRetryable = fmt.Errorf("atalaia: retryable")

// checkSem bounds how many commits the watcher adjudicates at once. A
// push (or a backfill of many pushes) can carry dozens of commits;
// without this the watcher fan-bombs Atalaia with concurrent /check
// calls. Size it to Atalaia's capacity, not GitLab's.
var checkSem = make(chan struct{}, 8)

func main() {
    glab, err := gitlab.NewClient(os.Getenv("GITLAB_TOKEN"),
        gitlab.WithBaseURL(os.Getenv("GITLAB_URL")))
    if err != nil {
        panic(err)
    }

    http.HandleFunc("/gitlab/push", handlePush(glab,
        os.Getenv("GITLAB_HOOK_TOKEN"),
        os.Getenv("ATALAIA_URL"),
        os.Getenv("ATALAIA_TOKEN")))

    http.ListenAndServe(":9000", nil)
}

func handlePush(glab *gitlab.Client, hookToken, atalaiaURL, atalaiaToken string) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        // 1. Verify the shared secret. GitLab sends it in X-Gitlab-Token.
        if !hmac.Equal([]byte(r.Header.Get("X-Gitlab-Token")), []byte(hookToken)) {
            http.Error(w, "forbidden", http.StatusForbidden)
            return
        }

        var ev pushEvent
        if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
            http.Error(w, err.Error(), http.StatusBadRequest)
            return
        }
        // 2. ACK immediately. GitLab times push hooks out around 10s.
        w.WriteHeader(http.StatusAccepted)

        // 3. Adjudicate asynchronously.
        go func() {
            for _, c := range ev.Commits {
                if err := process(glab, atalaiaURL, atalaiaToken, ev.ProjectID, c.ID); err != nil {
                    fmt.Fprintf(os.Stderr, "process %s: %v\n", c.ID, err)
                }
            }
        }()
    }
}

func process(glab *gitlab.Client, atalaiaURL, token string, projectID int, sha string) error {
    diffs, _, err := glab.Commits.GetCommitDiff(projectID, sha, nil)
    if err != nil {
        return err
    }
    unified := buildUnifiedDiff(diffs)
    if unified == "" {
        return nil
    }

    // Bound concurrent adjudications so a multi-commit push can't
    // flood Atalaia. Block until a slot is free.
    checkSem <- struct{}{}
    defer func() { <-checkSem }()

    // Retry transient 503s with backoff. A 503 means "not adjudicated"
    // (queue full or scan inconclusive); dropping it would silently
    // skip a possibly-dirty commit.
    var resp *checkResponse
    backoff := time.Second
    for attempt := 0; attempt < 4; attempt++ {
        ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
        resp, err = check(ctx, atalaiaURL, token, unified)
        cancel()
        if err == nil {
            break
        }
        if err == errRetryable {
            time.Sleep(backoff)
            backoff *= 2
            continue
        }
        return err
    }
    if err != nil {
        // Still failing after retries: alert rather than drop. An
        // un-adjudicated commit is an operational incident, not a clean.
        return fmt.Errorf("commit %s left un-adjudicated: %w", sha, err)
    }

    // A partial scan (one detector failed, another produced findings)
    // returns 200 with verdicts plus detector_errors. Act on the
    // verdicts, but flag the gap so coverage isn't silently incomplete.
    if len(resp.Stats.DetectorErrors) > 0 {
        fmt.Fprintf(os.Stderr, "commit %s: partial scan, detectors failed: %+v\n",
            sha, resp.Stats.DetectorErrors)
    }
    for _, v := range resp.Verdicts {
        switch v.Verdict {
        case "confirmed":
            notify(projectID, sha, v) // email / slack / open issue / block merge
        case "unreviewed":
            // The LLM returned no verdict for this finding (rare). It is
            // NOT a confirmed credential — don't page on it — but also
            // NOT clean. Safest is to re-enqueue the commit for another
            // pass (the model is non-deterministic; a retry almost always
            // yields a real verdict). Do not silently drop it.
            requeue(projectID, sha)
        }
    }
    return nil
}

func buildUnifiedDiff(files []*gitlab.Diff) string {
    var b strings.Builder
    for _, f := range files {
        oldPath, newPath := f.OldPath, f.NewPath
        if f.NewFile {
            oldPath = "/dev/null"
        }
        if f.DeletedFile {
            newPath = "/dev/null"
        }
        fmt.Fprintf(&b, "diff --git a/%s b/%s\n", f.OldPath, f.NewPath)
        fmt.Fprintf(&b, "--- a/%s\n+++ b/%s\n", oldPath, newPath)
        b.WriteString(f.Diff)
        if !strings.HasSuffix(f.Diff, "\n") {
            b.WriteByte('\n')
        }
    }
    return b.String()
}

func check(ctx context.Context, endpoint, token, diff string) (*checkResponse, error) {
    req, err := http.NewRequestWithContext(ctx, http.MethodPost,
        endpoint+"/check", bytes.NewReader([]byte(diff)))
    if err != nil {
        return nil, err
    }
    req.Header.Set("content-type", "text/x-diff")
    if token != "" {
        req.Header.Set("authorization", "Bearer "+token)
    }

    resp, err := http.DefaultClient.Do(req)
    if err != nil {
        return nil, err
    }
    defer resp.Body.Close()

    switch resp.StatusCode {
    case http.StatusOK:
        var out checkResponse
        if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
            return nil, err
        }
        return &out, nil
    case http.StatusServiceUnavailable:
        // Queue full or scan inconclusive. Transient: retry, do not
        // treat as clean.
        return nil, errRetryable
    default:
        b, _ := io.ReadAll(resp.Body)
        return nil, fmt.Errorf("atalaia: %d %s", resp.StatusCode, b)
    }
}

func notify(projectID int, sha string, v verdict) {
    // your policy: email the author, open an issue, post to Slack/Teams,
    // mark the MR un-mergeable via the API, etc.
    _ = sha256.New() // placeholder
}
```

### Things to get right

- **ACK fast, adjudicate slow.** GitLab's 10s window is a hard ceiling. LLM round-trip goes in the goroutine, never in the request handler.
- **Verify the hook token.** It's the only thing between your watcher and a public unauthenticated POST endpoint. Header: `X-Gitlab-Token`.
- **Deduplicate alerts.** Watcher receives every commit. Alert per-commit and you spam on rebases. Key dedup on `(project_id, finding_id)`. Atalaia's `finding_id` is stable across re-runs (`sha256(file:line:match)[:12]`).
- **Pick the right LLM context.** For typical commits (< 32K tokens) defaults are fine. For monorepo merges touching hundreds of files, see `llm.max_findings_per_request` and `llm.context_budget.input_tokens`. Response carries `stats.truncated: true` when the cap kicks in.
- **Treat 503 as "retry", never "clean".** Atalaia returns `503` when it can't adjudicate: the LLM queue is full, or a scan was inconclusive (a detector crashed/timed out and produced nothing). The commit was *not* scanned. Retry with backoff; if it still fails, raise an incident — do not let an un-adjudicated commit pass as clean. A `200` with a non-empty `stats.detector_errors[]` is a *partial* scan: the verdicts are real, but coverage was incomplete, so flag it.
- **Deep scans need their own timeout.** A deep request (`?deep=1`) makes one sequential LLM call per window (one window per file, capped at `llm.deep_scan.max_windows`), and at `--max-num-seqs 1` they do not overlap. Do not size the timeout from a short single-call `/check`. Do not size it from the absolute worst case either: `max_windows x llm.request_timeout` is 48 x 90s, over an hour, and `request_timeout` is a per-call guard against a hung backend rather than an expected duration. Measure your own diffs instead. Prompt size, findings, windows and thinking mode all affect latency. See the [current evaluation measurements](../internal/integration/testdata/ROUND3.md); small synthetic fixtures do not establish a safe timeout for large diffs. A few minutes is a sane starting point; watch `stats.deep_scan.latency_ms` and adjust. Raise the sketch's client timeout before you set `deep=true`, or the watcher will abandon requests the server is still working on.
- **The deep read cannot 503 your scan.** It never joins the LLM queue. It takes the slot only when one is free and nobody is waiting for it, one window at a time, and steps aside the moment an adjudication queues up. Under load it comes back `deferred` or `partial`; the detector-driven verdicts still return as a `200`. `llm.queue_max` is adjudication's alone. Watch `atalaia_deep_scan_total{result="deferred"}` and `{result="partial"}`: both climbing means the backend is saturated and deep coverage is being shed to protect the scan that matters.
- **Treat `deferred`, `partial` and `skipped` as valid scans.** They are not incomplete. Mark a scan incomplete only on a non-2xx, `detector_errors[]`, or `unreviewed > 0`. A watcher that flags every deferred deep read as "clean result not trustworthy" turns load shedding into lost trust for no reason: the shallow scan it is discarding ran in full. Re-request `deep` later if you want the coverage; do not re-scan.
- **Shed deep load with `sample_rate` or `max_added_lines`, not `require_findings`.** The deep read exists to find secrets in diffs the detectors missed, and most of those diffs have *zero* detector findings. `require_findings: true` restricts it to diffs the detectors already flagged, which throws away precisely that coverage; it is a precision knob for a deployment where cold recall proves too noisy, not a load lever. To shed load while keeping the coverage you turned deep on for: `sample_rate` runs the deep read on a fraction of eligible pushes, uniformly, so every kind of diff is still sampled; `max_added_lines` skips the biggest diffs, which cost the most windows and are the likeliest to truncate anyway. All three report `status: skipped` with the rule named, so the watcher can tell policy from load. The watcher can also simply not send `deep=true` for pushes it does not care about; it is per-request.
- **Size `--max-num-seqs` from vLLM's own KV-cache line, not from the GPU's size.** `llm.max_inflight` should match the backend's real parallelism (`--max-num-seqs` for vLLM), and that number is almost never 1. At startup vLLM logs `GPU KV cache size: N tokens` and `Maximum concurrency for <max-model-len> tokens per request: Kx`. A 20 GiB H100 slice running Gemma 4 E4B (fp8 weights, fp8 KV) reports 735k tokens and 5.6x at the full 131k context; an adjudication call is under 24k tokens and a deep window about 7k, so the same cache holds dozens of those in flight. `--max-num-seqs 1` on that host was a leftover from a 10 GiB MIG and cost a busy instance most of its throughput for nothing. Start at 8, set `max_inflight` to match, and watch `vllm:num_preemptions_total`: preemptions climbing means the cache is genuinely full and the number is too high. A model that barely fits flips this: [Qwen4-35B-A3B on 40 GiB](#qwen4-35b-a3b-on-a-40-gib-gpu) runs one sequence, because that memory buys context, and `max_inflight` is 1 to match. Raising the *watcher's* concurrency without raising these only deepens the queue.
- **Cap reasoning when thinking is on.** Gemma 4 with `enable_thinking: true` occasionally reasons until it hits `context_budget.output_tokens` and never writes its answer. vLLM 0.20.2 turns that into a 500 on atalaia's forced tool calls, which surfaces as a failed deep read (`deep window N/M: llm status 500`) or a 502. Set `llm.thinking_token_budget` (2048 with the default 4096 output tokens) so vLLM closes the thinking block and the model still answers. vLLM honours it when started with a reasoning parser (`--reasoning-parser gemma4` or `qwen4`); without a reasoning parser or `--reasoning-config` it rejects every request, so leave it at 0 on other backends. Atalaia also retries a backend 5xx once, which covers the residual cases.
- **Keep `llm.deep_scan.review` on.** The deep read proposes with a recall posture, so on its own it reports strings it misjudged: message templates, shell commands, test tokens. Review puts every grounded value through the default-dismiss adjudication a detector finding gets and reports only the confirmed ones. On the evaluation corpus it removed every deep-read false alarm it saw and kept 95% of real catches. It costs one extra LLM call on windows that produced a grounded value. Values it could not review are withheld under `status: partial`, never reported unreviewed. Watch `atalaia_deep_review_total` by `outcome`.
- **Discoveries are not verdicts.** `discoveries[]` is the lower-trust channel: model judgement grounded against the diff and confirmed by review, with no detector corroborating it. Route it somewhere a human reads (a triage channel, a weekly digest), not to the same pager that `confirmed` verdicts drive, and never to a merge gate.
- **Cap your own concurrency.** A push can carry dozens of commits and a backfill many pushes. Bound how many `/check` calls are in flight at once (the `checkSem` in the sketch). Atalaia bounds subprocess detectors and the LLM internally, but an unbounded watcher fan-out still buries it under queue depth and earns you 503s. Size the cap to Atalaia's capacity.
- **Policy lives in the watcher, not in Atalaia.** Atalaia returns verdicts. Whether to block the MR, open an issue, page someone is your call and will change over time. Keep policy out of the secret-scanner so you can re-tune without redeploying it.

### Operational checklist

- [ ] Atalaia + LLM healthchecked from your monitoring. Scrape `/metrics`, alert on `atalaia_check_requests_total{status="5xx"}` non-zero, on `atalaia_detector_errors_total` ticking up (scans failing/timing out), on `atalaia_llm_queue_depth` saturating, on `atalaia_llm_missing_verdict_total` ticking up.
- [ ] Watcher retries Atalaia 503s with backoff and alerts on un-adjudicated commits, rather than treating them as clean. Watcher bounds its own concurrent `/check` calls.
- [ ] Each caller has its own client token, rotated with that caller's credential. Only the client that stores fingerprints has `fingerprints: true`.
- [ ] Audit log opted in *only* on a separate, restricted volume. Raw matches land there when `observability.audit.reveal_matches: true`.
- [ ] Detector binaries (trufflehog, kingfisher) pinned via the container image or Makefile. Bump deliberately, not on every release.
