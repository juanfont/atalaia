# Atalaia

<p align="center"><img src="atalaia_logo.png" alt="Atalaia logo" width="240"/></p>

<p align="center">
  <a href="https://github.com/juanfont/atalaia/actions/workflows/ci.yml"><img src="https://github.com/juanfont/atalaia/actions/workflows/ci.yml/badge.svg" alt="ci"></a>
  <a href="https://github.com/juanfont/atalaia/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-BSD--3--Clause-blue.svg" alt="license"></a>
</p>

Atalaia is a stateless HTTP service that filters false positives out of regex secret scanners (`gitleaks`, `trufflehog`, and optionally `kingfisher`) using a local OpenAI-compatible LLM.

Send a unified diff to `POST /check`, or upload repository files to `POST /scan/tree`. Atalaia runs the enabled detectors in parallel, deduplicates their findings, asks the model to review each match in its surrounding code, and returns a verdict per finding (`confirmed`, `dismissed`, or `unreviewed`).

Regex scanners are noisy enough that teams either ignore them or spend time triaging test fixtures and placeholder keys by hand. Letting a local model judge each candidate in context cuts most of that noise without sending code or secrets to an external API. You can call Atalaia from a pre-commit hook or CI job, or run a single instance behind a GitLab, GitHub, or Bitbucket webhook to scan every push across an organisation.

> _atalaia_, from Andalusi Arabic _ṭalāyiʿ_ through Galician-Portuguese, the watchtower posted ahead of the army to see what is coming.

## How it works

```
  POST /check (unified diff)   or   POST /scan/tree (multipart files -> tmpfs)
                       │
                       ▼
           run detectors in parallel
            ├─ gitleaks (in-process Go library)
            ├─ trufflehog (subprocess, AGPL fence)
            └─ kingfisher (subprocess, optional)
                       │
                       ▼
           deduplicate by (file, line, match)
                       │
                       ▼
           short-circuits (verified secrets, known sentinels,
           JDK cacerts default, paired access key IDs)
                       │
                       ▼
           adjudicate via local LLM (tool calls, batched)  ──► vLLM / OpenAI API
                       │
                       ├─ opt-in deep read (/check only):
                       │  reads added lines cold, grounds values in the diff,
                       │  reviews each match through adjudication -> discoveries[]
                       ▼
           verdicts[] + optional discoveries[] + stats
```

Atalaia ships as a single Go binary next to an OpenAI-compatible model server ([vLLM](https://docs.vllm.ai), llama.cpp, Ollama) on the same host or a private network. It never stores diffs, files, findings, or verdicts; the caller decides whether to block a merge, open an issue, or notify a developer.

A few notable features beyond basic diff checking:

- **Tree scan mode (`POST /scan/tree`).** Opt-in multipart endpoint for scanning a repository's current files instead of synthetic diffs. Files are written to a per-request directory on a Linux `tmpfs` mount (verified via `statfs` at startup and deleted as soon as detection finishes), so `trufflehog` and `kingfisher` run in native directory mode with real paths, exact line numbers across duplicate copies of a key, and path allowlists. Tree requests share the LLM slot at lower priority than `/check` so pushes keep their latency.
- **History sweeps (`/sweeps`).** Opt-in background scans of a repository's whole history. A caller uploads `git bundle create --all`; Atalaia walks every commit, reports each secret once at the commit that introduced it, says whether it is still in `HEAD`, and reviews findings only while no `/check` or `/scan/tree` request wants the model. Results come back by polling a job ID. Repository data sits on disk for the life of the job only; put the sweep directory on a throwaway encrypted volume.
- **Deep read (`deep=true` / `?deep=1` on `/check`).** Optional second pass for non-gating callers like webhook watchers. The model reads added lines cold to catch credentials no detector rule matched. Every proposed value must appear verbatim in the diff (otherwise it is discarded) and passes through the same adjudication prompt before landing in `discoveries[]`. Off by default.
- **Keyed fingerprints.** When `ATALAIA_FINGERPRINT_KEY` is configured, verdicts and discoveries carry an opaque keyed HMAC (`fingerprint`) for clients explicitly granted `fingerprints: true`. This lets a caller track the same secret across files and commits without ever storing the raw value.

## Quickstart

### Docker Compose (local demo)

The repository includes a [docker-compose.yml](docker-compose.yml) that runs Atalaia alongside Ollama:

```sh
docker compose up -d
curl -X POST -H 'content-type: text/x-diff' \
    --data-binary @your.diff \
    http://localhost:8080/check
```

The first `/check` pulls `qwen2.5:1.5b` (~1 GB) into the Ollama volume. CPU Ollama is slow and meant only for testing the plumbing. For real workloads, run vLLM on a GPU and set `ATALAIA_LLM_ENDPOINT` and `ATALAIA_LLM_MODEL`.

### Container image

Tagged releases publish a multi-arch image (`linux/amd64`, `linux/arm64`, non-root, ~110 MB) to GHCR with `atalaia` plus pinned `trufflehog` and `kingfisher` binaries:

```sh
docker run --rm -p 8080:8080 \
  -e ATALAIA_LLM_ENDPOINT=http://vllm:8000/v1 \
  -e ATALAIA_LLM_MODEL=google/gemma-4-E4B-it \
  ghcr.io/juanfont/atalaia:latest
```

To supply custom rulesets or config, mount them into `/etc/atalaia/`:

```sh
docker run --rm -p 8080:8080 \
  -v $PWD/atalaia.yaml:/etc/atalaia/atalaia.yaml:ro \
  -v $PWD/gitleaks.toml:/etc/atalaia/gitleaks.toml:ro \
  -e ATALAIA_LLM_ENDPOINT=http://vllm:8000/v1 \
  ghcr.io/juanfont/atalaia:latest
```

Prompt templates are bundled under `/etc/atalaia/prompts/` inside the image.

### From source

```sh
make build               # produces ./atalaia
make install-detectors   # installs pinned trufflehog and kingfisher
```

Start a local model server. On a 10 GB GPU, Gemma 4 E4B with FP8 weights and KV cache works well:

```sh
vllm serve google/gemma-4-E4B-it \
    --quantization fp8 --kv-cache-dtype fp8 \
    --max-model-len 131072 --max-num-seqs 8 \
    --host 127.0.0.1 --port 8000
```

On a 40 GiB GPU, Qwen4-35B-A3B scores better on the [holdout comparison](internal/integration/testdata/QWEN4-2026-12-08.md), though it requires a vLLM nightly and some memory tuning. See [docs/deployment.md](docs/deployment.md#qwen4-35b-a3b-on-a-40-gib-gpu).

Copy the example config, check it, and start the server:

```sh
cp config.example.yaml /etc/atalaia/atalaia.yaml
./atalaia validate -c /etc/atalaia/atalaia.yaml
./atalaia probe    -c /etc/atalaia/atalaia.yaml
./atalaia serve    -c /etc/atalaia/atalaia.yaml
```

## API

| Endpoint | Purpose |
|---|---|
| `POST /check` | Scan a unified diff (`text/x-diff` or JSON `{"diff": "..."}`). Returns verdicts, optional discoveries, and stats. |
| `POST /scan/tree` | Scan uploaded files (`multipart/form-data`) in native directory mode. Enabled when `server.tree.dir` is set. |
| `POST /sweeps`, `GET`/`DELETE /sweeps/{id}` | Sweep a repository's history from an uploaded git bundle, in the background. Enabled with `server.sweeps.enabled`. |
| `GET /healthz` | Liveness probe (always 200 while the process is running). |
| `GET /readyz` | Readiness probe (200/503 from the cached LLM healthcheck). |
| `GET /version` | Atalaia version, configured LLM model, and prompt template hashes. |

`/metrics` runs on a separate listener (`observability.metrics_addr`, default `:9090`) so Prometheus scraping stays off the main port.

See [docs/api.md](docs/api.md) for the full contract, redaction rules, status codes, and response examples. Go callers can import the wire types directly from [`github.com/juanfont/atalaia/apitypes`](apitypes) (standard library only, no transitive Atalaia dependencies).

## Configuration

Atalaia reads `atalaia.yaml` from `./`, `$HOME/.atalaia/`, or `/etc/atalaia/` (or `-c <path>`). Any YAML key can be overridden with an `ATALAIA_` environment variable by replacing dots with underscores (for example `llm.endpoint` becomes `ATALAIA_LLM_ENDPOINT`).

See [config.example.yaml](config.example.yaml) for every option:

- **Detectors:** choose enabled scanners (`detectors.enabled`), pass custom rule files (`detectors.gitleaks.config`, `detectors.trufflehog.config`, `detectors.kingfisher.rules`), filter trufflehog detectors, or append `extra_args`.
- **LLM:** endpoint, model, concurrency (`max_inflight`, `queue_max`), batch size (`max_findings_per_call`), context budgets, prompt profiles, and `deep_scan` settings.
- **Tree scan:** `server.tree.dir` (must be on `tmpfs`), `server.tree.max_files` (default 2,000), and `server.tree.max_inflight` (default 1).
- **History sweeps:** `server.sweeps.enabled`, `server.sweeps.dir` (mode 0700, wiped at startup), size and queue limits; clients need `sweeps: true`.
- **Clients and secrets:** named callers are declared under `server.clients`, with tokens supplied strictly through `ATALAIA_CLIENT_<NAME>_TOKEN` (at least 32 bytes). Secrets (`ATALAIA_CLIENT_*_TOKEN`, `ATALAIA_FINGERPRINT_KEY`, `ATALAIA_TAILSCALE_AUTH_KEY`) are refused if placed in the YAML file.

## Deployment and TLS

Atalaia serves plain HTTP. In production, either:

1. **Put it behind a reverse proxy on loopback.** Bind Atalaia to `127.0.0.1:8080` and terminate TLS in Caddy, nginx, or Envoy:
   ```
   atalaia.example.com {
       reverse_proxy 127.0.0.1:8080
   }
   ```
2. **Expose it only on a Tailscale or Headscale tailnet.** Set `tailscale.enabled: true`, `tailscale.listen_only: true`, and `ATALAIA_TAILSCALE_AUTH_KEY`. The host port stays unbound and tailnet ACLs control who can reach the service.

In either setup, configure `server.clients` so `/check` and `/scan/tree` require a bearer token per caller. `/healthz`, `/readyz`, and `/version` remain unauthenticated for probes. See [docs/deployment.md](docs/deployment.md) for systemd units, tmpfs mounts, and a worked GitLab webhook setup.

## Security and licensing

- **No persistent storage of secrets.** `/check` stays entirely in memory. `/scan/tree` writes uploaded files only to a Linux `tmpfs` directory verified with `statfs`, refuses `.git` paths and path escapes, caps path depth and directory count, and removes each request directory immediately after scanning (as well as any leftovers on startup). API responses and normal logs carry redacted `match_preview` values and scrubbed reasons, never raw matches.
- **No outbound network calls by default.** `trufflehog` runs with `--no-verification`. The only network traffic Atalaia initiates is to the configured LLM endpoint.
- **Trusted LLM boundary.** Prompts include the raw matched values so the model can inspect them. Run the model server on your own network, or point at an external provider only if your policy permits sending code and candidate secrets there.
- **AGPL subprocess boundary.** `trufflehog` is AGPL-3.0 ([source](https://github.com/trufflesecurity/trufflehog)). Atalaia invokes it only as a subprocess and never imports it as a Go module, keeping Atalaia under BSD-3-Clause (see [LICENSE](LICENSE)).

## Testing

```sh
make test                # unit tests (subprocess detector tests skip if binaries are absent)
make test-integration    # runs detector and API tests against local trufflehog
```

Against a running LLM backend, `make smoke CONFIG=path/to/atalaia.yaml` checks the end-to-end pipeline on a single diff, and `make smoke-corpus CONFIG=...` runs the [200-fixture evaluation corpus](internal/integration/testdata/README.md) (including 87 positive/negative contrast pairs).

## Disclosure

Most of this repository was written with AI coding tools under human supervision, review, and testing. The config and logging bootstrap was borrowed from [Headscale](https://github.com/juanfont/headscale).
