package detector

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/juanfont/atalaia/internal/types"
)

// Kingfisher is the subprocess adapter for mongodb/kingfisher, written
// against kingfisher 2.22.0. Disabled by default; opt in by adding
// "kingfisher" to detectors.enabled.
//
// Behaviour of 2.22.0 that shapes this adapter:
//   - stdin is the path "-", and kingfisher copies it to a temporary
//     file under $TMPDIR before scanning. TMPDIR is set to cfg.TmpDir,
//     which validation requires to be tmpfs, so a diff never reaches
//     persistent disk.
//   - It validates findings against live provider APIs and checks
//     GitHub for updates unless told not to. --no-validate (unless
//     cfg.Validate) and --no-update-check keep it offline.
//   - Exit code 0 means clean, 200 means findings, anything else is a
//     failure.
//   - Compiling its rules takes about 10s. A usable rule cache cuts a
//     run to well under a second; Warm builds it at startup.
type Kingfisher struct {
	cfg types.KingfisherConfig
}

func NewKingfisher(cfg types.KingfisherConfig) *Kingfisher {
	return &Kingfisher{cfg: cfg}
}

func (k *Kingfisher) Name() string { return "kingfisher" }

// kingfisherExitFindings is kingfisher's exit code for "scan succeeded
// and reported findings".
const kingfisherExitFindings = 200

// kingfisherRecord is one JSONL line. Finding records carry rule and
// finding; audit and summary records carry neither and are skipped.
type kingfisherRecord struct {
	Rule *struct {
		Name string `json:"name"`
		ID   string `json:"id"`
	} `json:"rule"`
	Finding *struct {
		Snippet    string `json:"snippet"`
		Line       int    `json:"line"`
		Path       string `json:"path"`
		Validation struct {
			Outcome string `json:"outcome"`
		} `json:"validation"`
	} `json:"finding"`
}

func (r kingfisherRecord) finding() (Finding, string, bool) {
	if r.Rule == nil || r.Finding == nil || r.Finding.Snippet == "" {
		return Finding{}, "", false
	}
	name := r.Rule.Name
	if name == "" {
		name = r.Rule.ID
	}
	outcome := r.Finding.Validation.Outcome
	return Finding{
		DetectorType: "kingfisher",
		DetectorName: name,
		Rule:         r.Rule.ID,
		Line:         r.Finding.Line,
		Match:        r.Finding.Snippet,
		Verified:     outcome == "active" || outcome == "valid",
	}, r.Finding.Path, true
}

func (k *Kingfisher) bin() string {
	if k.cfg.Binary == "" {
		return "kingfisher"
	}
	return k.cfg.Binary
}

// stdinArgs is the command line for /check: the diff arrives on stdin.
func (k *Kingfisher) stdinArgs() []string { return k.args("-") }

// treeArgs is the command line for /scan/tree. --git-history none scans
// only the uploaded files, never history: /scan/tree refuses .git paths,
// and this holds even if a repository appeared under dir.
func (k *Kingfisher) treeArgs(dir string) []string {
	return append(k.args(dir), "--git-history", "none")
}

func (k *Kingfisher) args(input string) []string {
	// --no-extract-archives: kingfisher would unpack archives found in
	// the input into TMPDIR (tmpfs, so RAM). A small zip bomb in a tree
	// request could exhaust it, and Atalaia reviews source, not archives.
	args := []string{"scan", input, "--format", "jsonl", "--no-update-check", "--no-extract-archives"}
	if !k.cfg.Validate {
		args = append(args, "--no-validate")
	}
	if k.cfg.Rules != "" {
		args = append(args, "--rules-path", k.cfg.Rules)
	}
	if k.cfg.Confidence != "" {
		args = append(args, "--confidence", k.cfg.Confidence)
	}
	if k.cfg.RuleCacheDir != "" {
		args = append(args, "--rule-cache-dir", k.cfg.RuleCacheDir)
	}
	return append(args, k.cfg.ExtraArgs...)
}

func (k *Kingfisher) command(ctx context.Context, args []string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, k.bin(), args...)
	if k.cfg.TmpDir != "" {
		cmd.Env = append(os.Environ(), "TMPDIR="+k.cfg.TmpDir)
	}
	return cmd
}

// run starts cmd, hands stdout to parse, and classifies the exit code.
// parse returns how many findings it kept and dropped.
func (k *Kingfisher) run(cmd *exec.Cmd, parse func(io.Reader) (kept, dropped int)) error {
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("kingfisher: stdout pipe: %w", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("kingfisher: start %q: %w", k.bin(), err)
	}
	kept, dropped := parse(stdout)
	err = cmd.Wait()

	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &exitErr) && exitErr.ExitCode() == kingfisherExitFindings:
		if kept+dropped == 0 {
			// It says it found something and nothing parsed: the
			// output format changed. Never report that as clean.
			return errors.New("kingfisher: exit 200 (findings) but no finding records parsed; output format changed?")
		}
		return nil
	default:
		return fmt.Errorf("kingfisher: %w (stderr: %s)", err, lastLines(stderr.String(), 3))
	}
}

func (k *Kingfisher) Scan(ctx context.Context, diff []byte) ([]Finding, error) {
	cmd := k.command(ctx, k.stdinArgs())
	cmd.Stdin = bytes.NewReader(diff)
	var findings []Finding
	err := k.run(cmd, func(r io.Reader) (int, int) {
		findings = parseKingfisherStream(r, diff)
		return len(findings), 0
	})
	if err != nil {
		return nil, err
	}
	return findings, nil
}

// ScanTree runs `kingfisher scan <dir>` against the request's RAM-backed
// directory and maps reported paths back to repository paths.
func (k *Kingfisher) ScanTree(ctx context.Context, in TreeInput) ([]Finding, error) {
	cmd := k.command(ctx, k.treeArgs(in.Dir))
	var (
		findings []Finding
		dropped  int
	)
	err := k.run(cmd, func(r io.Reader) (int, int) {
		findings, dropped = parseKingfisherTreeStream(r, in.Dir)
		return len(findings), dropped
	})
	if err != nil {
		return nil, err
	}
	if dropped > 0 {
		return findings, fmt.Errorf("kingfisher: dropped %d finding(s) with path outside request directory", dropped)
	}
	return findings, nil
}

// WarmResult reports a startup warm-up run.
type WarmResult struct {
	Took time.Duration
	// CacheUsable is false when kingfisher refused its rule cache
	// directory. Every scan then recompiles its rules (about 10s), which
	// is longer than the default detector timeout.
	CacheUsable bool
}

// Warm runs one empty scan so kingfisher compiles its rules into the
// cache before the first request needs them.
func (k *Kingfisher) Warm(ctx context.Context) (WarmResult, error) {
	start := time.Now()
	cmd := k.command(ctx, k.stdinArgs())
	cmd.Stdin = strings.NewReader("")
	var stderr bytes.Buffer
	cmd.Stdout = io.Discard
	cmd.Stderr = &stderr
	err := cmd.Run()
	res := WarmResult{
		Took:        time.Since(start),
		CacheUsable: !strings.Contains(stderr.String(), "Ignoring unsafe or unavailable rule cache"),
	}
	var exitErr *exec.ExitError
	if err != nil && !(errors.As(err, &exitErr) && exitErr.ExitCode() == kingfisherExitFindings) {
		return res, fmt.Errorf("kingfisher warm-up: %w (stderr: %s)", err, lastLines(stderr.String(), 3))
	}
	return res, nil
}

// parseKingfisherStream reads finding records from a stdin scan. The
// reported line counts lines of the diff text and the path is
// kingfisher's temporary copy, so the value is placed by locating it in
// the diff, or in what the diff's base64 decodes to.
func parseKingfisherStream(r io.Reader, diff []byte) []Finding {
	loc := newLocator(diff)
	var out []Finding
	eachKingfisherRecord(r, func(rec kingfisherRecord) {
		f, _, ok := rec.finding()
		if !ok {
			return
		}
		f.Match = stripDiffMarkers(f.Match)
		if strings.Contains(f.Match, "\n") {
			// Whole value only: a first line such as "-----BEGIN ...
			// KEY-----" could match a decoy key earlier in the diff.
			f.File, f.Line = loc.whole(strings.TrimRight(f.Match, "\n"))
		} else {
			f.File, f.Line = loc.line(f.Match)
		}
		if f.File == "" {
			f.File, f.Line = loc.encoded(strings.TrimRight(f.Match, "\n"))
		}
		out = append(out, f)
	})
	return out
}

// parseKingfisherTreeStream reads finding records from a directory scan
// and strips rootDir from each path. A finding outside rootDir is
// dropped and counted.
func parseKingfisherTreeStream(r io.Reader, rootDir string) ([]Finding, int) {
	var out []Finding
	dropped := 0
	eachKingfisherRecord(r, func(rec kingfisherRecord) {
		f, path, ok := rec.finding()
		if !ok {
			return
		}
		repoPath, inside := mapTreePath(rootDir, path)
		if !inside {
			dropped++
			return
		}
		f.File = repoPath
		out = append(out, f)
	})
	return out, dropped
}

// stripDiffMarkers turns a value kingfisher matched across lines of the
// diff text back into the file's value: each continuation line loses
// its "+" (added) or " " (context) marker. A single-line value is
// returned unchanged.
func stripDiffMarkers(v string) string {
	if !strings.Contains(v, "\n") {
		return v
	}
	lines := strings.Split(v, "\n")
	for i := 1; i < len(lines); i++ {
		if l := lines[i]; l != "" && (l[0] == '+' || l[0] == ' ') {
			lines[i] = l[1:]
		}
	}
	return strings.Join(lines, "\n")
}

func eachKingfisherRecord(r io.Reader, fn func(kingfisherRecord)) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var rec kingfisherRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			continue
		}
		fn(rec)
	}
	// Drain anything left so the process never blocks on a full pipe.
	_, _ = io.Copy(io.Discard, r)
}

// lastLines keeps the tail of kingfisher's stderr for an error message.
// Its log lines name rules and paths, never matched values.
func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " | ")
}
