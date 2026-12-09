package detector

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os/exec"
	"strings"

	"github.com/juanfont/atalaia/internal/types"
)

// Trufflehog is the subprocess adapter for trufflesecurity/trufflehog.
//
// Trufflehog is AGPL-3.0 and is therefore invoked as a subprocess so
// Atalaia can stay BSD-3-Clause. Never import it as a Go module.
type Trufflehog struct {
	cfg types.TrufflehogConfig
}

func NewTrufflehog(cfg types.TrufflehogConfig) *Trufflehog {
	return &Trufflehog{cfg: cfg}
}

func (t *Trufflehog) Name() string { return "trufflehog" }

// trufflehogResult mirrors the fields we consume from each JSONL line.
// Trufflehog emits many more fields; we keep this shape narrow.
type trufflehogResult struct {
	DetectorName        string `json:"DetectorName"`
	DetectorDescription string `json:"DetectorDescription"`
	Verified            bool   `json:"Verified"`
	Raw                 string `json:"Raw"`
	RawV2               string `json:"RawV2"`
	SourceMetadata      struct {
		Data map[string]json.RawMessage `json:"Data"`
	} `json:"SourceMetadata"`
}

func (t *Trufflehog) Scan(ctx context.Context, diff []byte) ([]Finding, error) {
	bin := t.cfg.Binary
	if bin == "" {
		bin = "trufflehog"
	}

	cmd := exec.CommandContext(ctx, bin, t.stdinArgs()...)
	cmd.Stdin = bytes.NewReader(diff)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("trufflehog: stdout pipe: %w", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("trufflehog: start %q: %w", bin, err)
	}

	findings := parseTrufflehogStream(stdout, diff)

	if err := cmd.Wait(); err != nil {
		// Trufflehog exits non-zero when it finds secrets in some
		// builds; treat findings as authoritative when we got any.
		if len(findings) == 0 {
			return nil, fmt.Errorf("trufflehog: %w (stderr: %s)", err, strings.TrimSpace(stderr.String()))
		}
	}
	return findings, nil
}

// trufflehogFilesystemMeta mirrors SourceMetadata.Data.Filesystem emitted
// by `trufflehog filesystem --json`.
type trufflehogFilesystemMeta struct {
	File string `json:"file"`
	Line int    `json:"line"`
}

// ScanTree runs `trufflehog filesystem <dir> --json --no-update` against
// the request's RAM-backed directory so trufflehog reports exact file
// and line positions and applies path allowlists natively.
func (t *Trufflehog) ScanTree(ctx context.Context, in TreeInput) ([]Finding, error) {
	bin := t.cfg.Binary
	if bin == "" {
		bin = "trufflehog"
	}

	cmd := exec.CommandContext(ctx, bin, t.treeArgs(in.Dir)...)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("trufflehog: stdout pipe: %w", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("trufflehog: start %q: %w", bin, err)
	}

	findings, dropped := parseTrufflehogTreeStream(stdout, in.Dir)

	if err := cmd.Wait(); err != nil {
		if len(findings) == 0 && dropped == 0 {
			return nil, fmt.Errorf("trufflehog: %w (stderr: %s)", err, strings.TrimSpace(stderr.String()))
		}
	}
	if dropped > 0 {
		return findings, fmt.Errorf("trufflehog: dropped %d finding(s) with path outside request directory", dropped)
	}
	return findings, nil
}

// parseTrufflehogTreeStream reads JSONL from `trufflehog filesystem`
// and strips rootDir from every reported file path. Any finding whose
// path does not lie under rootDir is dropped and counted.
func parseTrufflehogTreeStream(r io.Reader, rootDir string) ([]Finding, int) {
	var out []Finding
	dropped := 0
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var res trufflehogResult
		if err := json.Unmarshal(line, &res); err != nil {
			continue
		}
		match := res.Raw
		if match == "" {
			match = res.RawV2
		}
		if match == "" {
			continue
		}
		var fsMeta trufflehogFilesystemMeta
		if rawFS, ok := res.SourceMetadata.Data["Filesystem"]; ok {
			_ = json.Unmarshal(rawFS, &fsMeta)
		}
		repoPath, ok := mapTreePath(rootDir, fsMeta.File)
		if !ok {
			dropped++
			continue
		}
		out = append(out, Finding{
			DetectorType: "trufflehog",
			DetectorName: res.DetectorName,
			Rule:         res.DetectorName,
			File:         repoPath,
			Line:         fsMeta.Line,
			Match:        match,
			Verified:     res.Verified,
		})
	}
	return out, dropped
}

// parseTrufflehogStream reads JSONL from r and returns canonical
// findings. file/line metadata is derived by searching the diff for
// the Raw match value, since `trufflehog stdin` does not preserve
// source positions.
func parseTrufflehogStream(r io.Reader, diff []byte) []Finding {
	var out []Finding
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var res trufflehogResult
		if err := json.Unmarshal(line, &res); err != nil {
			continue
		}
		match := res.Raw
		if match == "" {
			match = res.RawV2
		}
		if match == "" {
			continue
		}
		file, lineNum := locateRewritten(diff, match)
		out = append(out, Finding{
			DetectorType: "trufflehog",
			DetectorName: res.DetectorName,
			Rule:         res.DetectorName,
			File:         file,
			Line:         lineNum,
			Match:        match,
			Verified:     res.Verified,
		})
	}
	return out
}

// stdinArgs is the command line for /check: the diff arrives on stdin.
func (t *Trufflehog) stdinArgs() []string {
	return t.commonArgs("stdin")
}

// treeArgs is the command line for /scan/tree. --exclude-paths exists
// only here: trufflehog stdin rejects it, and stdin input has no paths.
func (t *Trufflehog) treeArgs(dir string) []string {
	args := t.commonArgs("filesystem")
	if t.cfg.ExcludePaths != "" {
		args = append(args, "--exclude-paths", t.cfg.ExcludePaths)
	}
	return append(args, dir)
}

func (t *Trufflehog) commonArgs(source string) []string {
	// --no-update suppresses trufflehog's self-update check, which
	// fails (and exits 1) whenever the binary isn't writable: CI
	// runners, containers, and any non-root install path.
	args := []string{source, "--json", "--no-update"}
	if !t.cfg.Verify {
		args = append(args, "--no-verification")
	}
	if t.cfg.Config != "" {
		args = append(args, "--config", t.cfg.Config)
	}
	for _, d := range t.cfg.IncludeDetectors {
		args = append(args, "--include-detectors", d)
	}
	for _, d := range t.cfg.ExcludeDetectors {
		args = append(args, "--exclude-detectors", d)
	}
	return append(args, t.cfg.ExtraArgs...)
}

// locateRewritten places a trufflehog stdin value in the diff. trufflehog
// does not report positions on stdin, and its value is not always text
// from the diff: it rewrites connection URLs (adds the default port,
// drops the path and query) and returns multi-line values whole.
//
// Each fallback must be confirmed, because a wrong line hands the model
// the wrong context, and a decoy planted earlier in the diff could steer
// a real secret toward a dismissal:
//   - a multi-line value matches only whole, inside one run of added
//     lines, never by its first line alone;
//   - a URL's "user:password@" or password counts only on a line that
//     also holds the URL's host.
//
// Anything unconfirmed stays unlocated. The value itself is kept as the
// match.
func locateRewritten(diff []byte, raw string) (string, int) {
	if file, line := locateInDiff(diff, raw); file != "" {
		return file, line
	}
	if v := strings.TrimRight(raw, "\n"); strings.Contains(v, "\n") {
		return locateInBlocks(diff, v)
	}
	u, err := url.Parse(raw)
	if err != nil || u.User == nil || u.Hostname() == "" {
		return "", 0
	}
	pw, ok := u.User.Password()
	if !ok || pw == "" {
		return "", 0
	}
	candidates := []string{u.User.String() + "@"}
	if enc, ok := userinfoPassword(raw); ok {
		candidates = append(candidates, enc)
	}
	candidates = append(candidates, pw)
	host := u.Hostname()
	for _, c := range candidates {
		if file, line := locateLineWith(diff, c, host); file != "" {
			return file, line
		}
	}
	return "", 0
}

// locateInBlocks finds a multi-line value whole inside one contiguous
// run of added lines and returns the line it starts on.
func locateInBlocks(diff []byte, value string) (string, int) {
	for _, block := range WalkDiff(diff) {
		if idx := strings.Index(block.Content, value); idx >= 0 {
			return block.Path, block.StartLine + strings.Count(block.Content[:idx], "\n")
		}
	}
	return "", 0
}

// locateLineWith finds the first added line holding both needle and host.
func locateLineWith(diff []byte, needle, host string) (string, int) {
	for _, block := range WalkDiff(diff) {
		for i, line := range strings.Split(block.Content, "\n") {
			if strings.Contains(line, needle) && strings.Contains(line, host) {
				return block.Path, block.StartLine + i
			}
		}
	}
	return "", 0
}

// userinfoPassword returns a URL's password as written, percent
// escapes included, which is how it appears in the diff.
func userinfoPassword(raw string) (string, bool) {
	_, rest, ok := strings.Cut(raw, "://")
	if !ok {
		return "", false
	}
	userinfo, _, ok := strings.Cut(rest, "@")
	if !ok {
		return "", false
	}
	_, pw, ok := strings.Cut(userinfo, ":")
	return pw, ok && pw != ""
}
