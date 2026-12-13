# Atalaia

<p align="center"><img src="atalaia_logo.png" alt="Atalaia logo" width="240"/></p>

<p align="center">
  <a href="https://github.com/juanfont/atalaia/actions/workflows/ci.yml"><img src="https://github.com/juanfont/atalaia/actions/workflows/ci.yml/badge.svg" alt="ci"></a>
  <a href="https://github.com/juanfont/atalaia/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-BSD--3--Clause-blue.svg" alt="license"></a>
</p>

Regex secret scanners drown teams in test fixtures and placeholder keys until everybody stops reading the alerts. Atalaia sits in front of `gitleaks`, `trufflehog`, and optionally `kingfisher` as a stateless HTTP service, and uses a local OpenAI-compatible LLM to filter out the noise.

Send a unified diff to `POST /check` or repository files to `POST /scan/tree`. Atalaia runs the enabled detectors in parallel, deduplicates what they find, asks the model to judge each match in its surrounding code, and returns a verdict per finding: `confirmed`, `dismissed`, or `unreviewed`. Call it from CI or behind a git webhook watching every push. Atalaia does not block merges or page anyone; the caller decides what to do with a verdict.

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

Atalaia is a single Go binary meant to sit next to [vLLM](https://docs.vllm.ai) or llama.cpp on the same host or a private network. Yes, the prompts include the raw matched value so the model can inspect it, which is why the model belongs on hardware you control. API responses and normal logs only carry redacted previews.

Normally the regex detectors find candidates and the LLM filters them. You can also opt into a deep read with `deep=true` in JSON or `?deep=1` on a raw `/check` diff. That runs a second pass where the model reads added lines cold to catch secrets no rule matched. Every proposed value must appear verbatim in the diff and survive the regular adjudication prompt before landing in `discoveries[]`. Keep it off on blocking hooks and use it on async watchers.

Other endpoints and options:

- `POST /scan/tree` accepts a multipart upload of repository files so `trufflehog` and `kingfisher` can run in native directory mode with real paths and path allowlists. Tree scans queue behind `/check` on the LLM slot so push latency stays flat.
- `/sweeps` runs a background scan across a repository's full git history. Upload `git bundle create --all`, and Atalaia walks every commit, traces each secret back to the commit that introduced it, checks whether it is still in `HEAD`, and only uses the LLM when no `/check` or `/scan/tree` request is waiting.
- Keyed fingerprints attach an opaque HMAC to verdicts and discoveries when `ATALAIA_FINGERPRINT_KEY` is set and a client has `fingerprints: true`, so downstream tools can track a secret across commits and repos without storing the raw value.

## Quickstart

### Docker Compose

[docker-compose.yml](docker-compose.yml) starts Atalaia next to Ollama so you can try it locally:

```sh
docker compose up -d
curl -X POST -H 'content-type: text/x-diff' \
    --data-binary @your.diff \
    http://localhost:8080/check
```

The first `/check` pulls `qwen2.5:1.5b`, roughly 1 GB, into the Ollama volume. Ollama on CPU is slow and only meant to verify the plumbing. For real workloads, run vLLM on a GPU and set `ATALAIA_LLM_ENDPOINT` and `ATALAIA_LLM_MODEL`.

### Container image

Tagged releases publish a multi-arch image for `linux/amd64` and `linux/arm64` to GHCR, non-root and around 110 MB, with `atalaia`, `trufflehog`, and `kingfisher` bundled. Prompt templates live under `/etc/atalaia/prompts/`.

```sh
docker run --rm -p 8080:8080 \
  -e ATALAIA_LLM_ENDPOINT=http://vllm:8000/v1 \
  -e ATALAIA_LLM_MODEL=google/gemma-4-E4B-it \
  ghcr.io/juanfont/atalaia:latest
```

Mount custom rulesets or config under `/etc/atalaia/`:

```sh
docker run --rm -p 8080:8080 \
  -v $PWD/atalaia.yaml:/etc/atalaia/atalaia.yaml:ro \
  -v $PWD/gitleaks.toml:/etc/atalaia/gitleaks.toml:ro \
  -e ATALAIA_LLM_ENDPOINT=http://vllm:8000/v1 \
  ghcr.io/juanfont/atalaia:latest
```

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

On a 40 GiB GPU, Qwen4-35B-A3B scored 28/32 on our [frozen holdout](internal/integration/testdata/QWEN4-2026-12-08.md) versus 25/32 for Gemma 4 26B-A4B, though it needs a vLLM nightly and some memory flags. See [docs/deployment.md](docs/deployment.md#qwen4-35b-a3b-on-a-40-gib-gpu).

Copy the example config, validate it, probe the LLM, and start the server:

```sh
cp config.example.yaml /etc/atalaia/atalaia.yaml
./atalaia validate -c /etc/atalaia/atalaia.yaml
./atalaia probe    -c /etc/atalaia/atalaia.yaml
./atalaia serve    -c /etc/atalaia/atalaia.yaml
```

## API

| Endpoint | Purpose |
|---|---|
| `POST /check` | Scan a unified diff, sent as `text/x-diff` or JSON `{"diff": "..."}`. Returns verdicts, optional discoveries, and stats. |
| `POST /scan/tree` | Scan uploaded files as `multipart/form-data`. Enabled when `server.tree.dir` is set. |
| `POST /sweeps`, `GET`/`DELETE /sweeps/{id}` | Run, poll, or cancel a background history sweep. Enabled with `server.sweeps.enabled`. |
| `GET /healthz` | Liveness probe, always 200 while the process is up. |
| `GET /readyz` | Readiness probe, 200 or 503 from the cached LLM healthcheck. |
| `GET /version` | Atalaia version, configured LLM model, and prompt template hashes. |

Prometheus metrics run on a separate listener, `observability.metrics_addr`, `:9090` by default, so scraping stays off the main port.

The full contract, redaction rules, status codes, and response examples are in [docs/api.md](docs/api.md). Go callers can import [`github.com/juanfont/atalaia/apitypes`](apitypes) directly; it uses only the standard library and pulls in none of Atalaia's server dependencies.

## Configuration

Atalaia looks for `atalaia.yaml` in `./`, `$HOME/.atalaia/`, and `/etc/atalaia/`, or at the path given with `-c`. Any YAML key can be overridden with an `ATALAIA_` environment variable by turning dots into underscores, so `llm.endpoint` becomes `ATALAIA_LLM_ENDPOINT`.

Every option is documented in [config.example.yaml](config.example.yaml), covering detectors, LLM concurrency and budgets, tree scans, history sweeps, and client permissions.

Secrets never go in the YAML. Named callers live under `server.clients`, with tokens supplied only through `ATALAIA_CLIENT_<NAME>_TOKEN` of at least 32 bytes. `ATALAIA_FINGERPRINT_KEY` and `ATALAIA_TAILSCALE_AUTH_KEY` work the same way; putting any of them in the config file makes Atalaia refuse to start.

## Deployment and TLS

Atalaia serves plain HTTP on purpose. Bind it to `127.0.0.1:8080` behind Caddy or nginx,

```
atalaia.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

or expose it only on a Tailscale or Headscale tailnet by setting `tailscale.enabled: true`, `tailscale.listen_only: true`, and `ATALAIA_TAILSCALE_AUTH_KEY`. That leaves the host port unbound and lets tailnet ACLs control access.

Configure `server.clients` so `/check`, `/scan/tree`, and `/sweeps` require a bearer token per caller. `/healthz`, `/readyz`, and `/version` stay unauthenticated for probes. See [docs/deployment.md](docs/deployment.md) for systemd units, tmpfs setup, encrypted sweep disks, and a GitLab webhook example.

## Security and licensing

`/check` stays in memory and never writes diffs or verdicts to disk. `/scan/tree` writes uploads only to a Linux `tmpfs` mount checked with `statfs` at startup, rejects `.git` paths and path escapes, and deletes each request directory as soon as detection finishes. History sweeps are the one exception because whole repositories do not fit in RAM; each job directory is deleted when the job ends, the whole `server.sweeps.dir` is wiped at startup, and the directory belongs on a throwaway encrypted volume.

By default Atalaia makes no outbound network calls other than talking to your LLM endpoint. `trufflehog` runs with `--no-verification` and `kingfisher` with validation off.

`trufflehog` is [AGPL-3.0](https://github.com/trufflesecurity/trufflehog). Atalaia runs it strictly as a subprocess and never imports it as a Go module, keeping Atalaia under [BSD-3-Clause](LICENSE).

## Testing

```sh
make test                # unit tests, subprocess detector tests skip if binaries are absent
make test-integration    # detector and API tests against local trufflehog
```

Against a running LLM, `make smoke CONFIG=path/to/atalaia.yaml` checks a single diff end to end, and `make smoke-corpus CONFIG=...` runs the [evaluation corpus](internal/integration/testdata/README.md) of 200 fixtures in `diffs/`, including 87 positive/negative contrast pairs.

## Disclosure

Most of this repository was written with AI coding tools, reviewed and tested by hand. The config and logging bootstrap is borrowed from [Headscale](https://github.com/juanfont/headscale).
