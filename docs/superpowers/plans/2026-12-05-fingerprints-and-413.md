# Fingerprints and 413 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every verdict and discovery carries a keyed fingerprint of its value, so a client can recognise one secret wherever it appears without ever holding it; a body over the size cap is answered 413, not 400.

**Architecture:** A small `internal/fingerprint` package computes `HMAC-SHA256(key, normalised value)`. The handler computes it where the raw match is still in memory (`mergeVerdicts`, `convertDiscoveries`) and puts it on the wire types. The key comes from the environment only. `readCheckRequest` tells an oversized body apart from a malformed one.

**Tech Stack:** Go, stdlib `crypto/hmac`, `crypto/sha256`, `encoding/base64`; viper config as today.

**Spec:** Panopticon's `docs/superpowers/specs/2026-12-05-secrets-design.md`, section "Identity of a secret (Atalaia change)" and the 413 call under "Scanning (worker)".

## Global Constraints

- The fingerprint is `<version>:<base64url, no padding, of HMAC-SHA256(key, normalised value)>`, e.g. `v1:Qm9…`.
- Normalising trims whitespace and surrounding quotes (`"`, `'`, `` ` ``) and nothing else.
- The key is `fingerprint.key`, set only from `ATALAIA_FINGERPRINT_KEY`; the YAML example leaves it blank and says so. `fingerprint.version` defaults to `v1`.
- Without a key, no fingerprint: the field is omitted (`omitempty`), never an unkeyed hash.
- The raw value never leaves through the fingerprint path: no log line, no audit entry carries it or the key.
- `apitypes` stays stdlib-only.

## Review Focus

- A key shorter than 32 bytes: refused at config validation, since a short key makes the fingerprint guessable. Pinned in Task 1.
- The same value at two lines of two files in one request: one fingerprint for both. Pinned in Task 2.
- A value that differs only by surrounding quotes or trailing newline: one fingerprint. Pinned in Task 1.
- A body exactly at `max_body_bytes`: accepted; one byte over: 413. Pinned in Task 3.
- A JSON body over the cap: 413 too, not "invalid JSON". Pinned in Task 3.

---

### Task 1: The fingerprint package and its config

**Files:**
- Create: `internal/fingerprint/fingerprint.go`, `internal/fingerprint/fingerprint_test.go`
- Modify: `internal/types/config.go` (a `FingerprintConfig{Key []byte; Version string}` on `Config`, read from `fingerprint.key` and `fingerprint.version`, validated), `config.example.yaml`

**Interfaces:**
- Produces: `fingerprint.Of(key []byte, version, value string) string`, `""` when `key` is empty; `fingerprint.Normalise(value string) string`; `types.Config.Fingerprint`.

- [ ] **Step 1: Write the failing tests**

```go
func TestOfIsKeyedAndVersioned(t *testing.T) {
	k := []byte("0123456789abcdef0123456789abcdef")
	a := Of(k, "v1", "AKIAIOSFODNN7EXAMPLE")
	if !strings.HasPrefix(a, "v1:") || strings.Contains(a, "=") { t.Fatalf("%q", a) }
	if a != Of(k, "v1", `"AKIAIOSFODNN7EXAMPLE"`+"\n") { t.Fatal("quotes and whitespace change it") }
	if a == Of([]byte("fedcba9876543210fedcba9876543210"), "v1", "AKIAIOSFODNN7EXAMPLE") { t.Fatal("key ignored") }
	if Of(k, "v2", "AKIAIOSFODNN7EXAMPLE")[:3] != "v2:" { t.Fatal("version ignored") }
	if Of(nil, "v1", "AKIAIOSFODNN7EXAMPLE") != "" { t.Fatal("unkeyed fingerprint") }
}
```

and in `internal/types`: `TestFingerprintKeyTooShort` (a 16-byte `ATALAIA_FINGERPRINT_KEY` fails validation with an error naming `fingerprint.key`), `TestFingerprintKeyOnlyFromEnv` (a key in the YAML file is refused, as `server.auth_token` should be).

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./internal/fingerprint/ ./internal/types/ -run 'Fingerprint|Of'`
Expected: FAIL, `undefined: Of`.

- [ ] **Step 3: Implement `Of`, `Normalise` and the config**

`Normalise` = `strings.TrimSpace`, then strip one matching pair of surrounding quotes. `Of` = `version + ":" + base64.RawURLEncoding.EncodeToString(hmac.New(sha256.New, key)…)`. Config: minimum key length 32 bytes; `config.example.yaml` gets a `fingerprint:` block with `key: ""  # only from ATALAIA_FINGERPRINT_KEY; 32 bytes or more` and `version: v1`.

- [ ] **Step 4: Run them to see them pass**

Run: `go test ./internal/fingerprint/ ./internal/types/`
Expected: PASS.

- [ ] **Step 5: Commit**

`git commit -m "feat(fingerprint): a keyed HMAC of a finding's value"` with the files above.

### Task 2: Fingerprints on the wire

**Files:**
- Modify: `apitypes/types.go` (`Fingerprint string \`json:"fingerprint,omitempty"\`` on `Verdict` and `Discovery`, with a comment: keyed, opaque, only equal values match, absent without a configured key), `apitypes/types_test.go`
- Modify: `internal/api/handlers.go` (`mergeVerdicts(deduped, decisions, fp func(string) string)`, `convertDiscoveries(in, fp)`; `Check` passes `func(v string) string { return fingerprint.Of(a.config.Fingerprint.Key, a.config.Fingerprint.Version, v) }`)
- Test: `internal/api/api_test.go`
- Modify: `docs/api.md` (the field, under Response), `CHANGELOG.md`

**Interfaces:**
- Consumes: `fingerprint.Of` (Task 1).
- Produces: `apitypes.Verdict.Fingerprint`, `apitypes.Discovery.Fingerprint`. Panopticon's plan imports these.

- [ ] **Step 1: Write the failing tests**

`TestCheck_FingerprintSameValueTwoPlaces`: with a key configured, a diff adding the same AWS key in `a.env` line 3 and `b/c.yml` line 10 returns two verdicts with different `id` and equal, non-empty `fingerprint`. `TestCheck_NoKeyNoFingerprint`: without a key the response JSON has no `"fingerprint"` key at all. `TestCheck_FingerprintNotInAudit`: with audit on and `reveal_matches` off, the audit line holds no fingerprint key material and no raw value (assert the raw value string is absent).

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./internal/api/ -run Fingerprint`
Expected: FAIL, `Fingerprint` undefined on `apitypes.Verdict`.

- [ ] **Step 3: Add the field and compute it in `mergeVerdicts` and `convertDiscoveries`**, from `d.Match` before it is dropped.

- [ ] **Step 4: Run all of Atalaia's tests**

Run: `go test ./...`
Expected: PASS.

- [ ] **Step 5: Commit**

`git commit -m "feat(api): every verdict and discovery carries its fingerprint"`.

### Task 3: 413 for a body over the cap

**Files:**
- Modify: `internal/api/handlers.go` (`readCheckRequest` returns a typed error when the `http.MaxBytesReader` limit is hit, in the JSON and raw branches; `Check` answers it with 413 and counts `metrics.CheckRequestsTotal.WithLabelValues("413")`)
- Test: `internal/api/api_test.go`
- Modify: `docs/api.md` (Status codes: 413 means split the diff, don't retry as is), `CHANGELOG.md`

**Interfaces:**
- Produces: HTTP 413 with the usual error body for a request over `server.max_body_bytes`. Panopticon records it as a coverage gap.

- [ ] **Step 1: Write the failing tests**

`TestCheck_TooLargeReturns413`: `max_body_bytes: 1024`; a raw diff of 1025 bytes → 413; of exactly 1024 bytes → not 413. `TestCheck_TooLargeJSONReturns413`: the same with a JSON body → 413, not 400.

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./internal/api/ -run TooLarge`
Expected: FAIL, got 400.

- [ ] **Step 3: Detect `*http.MaxBytesError` with `errors.As` in both branches and return the 413 error type.**

- [ ] **Step 4: Run all tests**

Run: `go test ./...`
Expected: PASS.

- [ ] **Step 5: Commit, and stop before releasing**

`git commit -m "fix(api): a body over the cap is 413, not 400"`. Tagging a release and pushing to GitHub is Juan's call; ask, naming the version (v0.9.0).
