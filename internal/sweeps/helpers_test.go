package sweeps

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/juanfont/atalaia/internal/detector"
	"github.com/juanfont/atalaia/internal/history"
)

// step is one commit of a test repository; an empty file value deletes.
type step struct {
	Branch string
	Files  map[string]string
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid",
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// buildRepo makes a repository, returns its directory.
func buildRepo(t *testing.T, steps []step) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	for i, s := range steps {
		if s.Branch != "" {
			if exec.Command("git", "-C", dir, "rev-parse", "--verify", "-q", "refs/heads/"+s.Branch).Run() == nil {
				git(t, dir, "checkout", "-q", s.Branch)
			} else {
				git(t, dir, "checkout", "-q", "-b", s.Branch)
			}
		}
		for name, content := range s.Files {
			p := filepath.Join(dir, name)
			if content == "" {
				_ = os.Remove(p)
				continue
			}
			_ = os.MkdirAll(filepath.Dir(p), 0o755)
			if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		git(t, dir, "add", "-A")
		// Distinct, increasing committer times keep walk order obvious.
		ts := "2026-01-01T00:00:" + twoDigits(i) + "Z"
		cmd := exec.Command("git", "-C", dir, "commit", "-q", "--allow-empty", "-m", "c")
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid",
			"GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_DATE="+ts, "GIT_COMMITTER_DATE="+ts)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("commit: %v %s", err, out)
		}
	}
	return dir
}

func twoDigits(i int) string { return string(rune('0'+i/10)) + string(rune('0'+i%10)) }

// openRepo bundles dir and opens it.
func openRepo(t *testing.T, dir string) (*history.Repo, []history.Commit) {
	t.Helper()
	b := filepath.Join(t.TempDir(), "r.bundle")
	git(t, dir, "bundle", "create", "-q", b, "--all")
	r, err := history.Open(b, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cs, err := r.Commits(1000)
	if err != nil {
		t.Fatal(err)
	}
	return r, cs
}

// regexDetector flags every match of re on added lines, located from
// the diff itself. need, when set, must also appear on the line.
type regexDetector struct {
	name string
	re   *regexp.Regexp
	need string
	// failMulti errors when the input holds more than one commit.
	failMulti bool
}

func (d regexDetector) Name() string    { return d.name }
func (d regexDetector) InProcess() bool { return true }

func (d regexDetector) Scan(_ context.Context, diff []byte) ([]detector.Finding, error) {
	if d.failMulti {
		seen := map[string]bool{}
		for _, b := range detector.WalkDiff(diff) {
			c, _, _ := history.SplitPath(b.Path)
			seen[c] = true
		}
		if len(seen) > 1 {
			return nil, errors.New("batch too big")
		}
	}
	var out []detector.Finding
	for _, b := range detector.WalkDiff(diff) {
		for i, line := range strings.Split(b.Content, "\n") {
			if d.need != "" && !strings.Contains(line, d.need) {
				continue
			}
			for _, m := range d.re.FindAllString(line, -1) {
				out = append(out, detector.Finding{DetectorType: d.name, DetectorName: d.name, Rule: "r",
					File: b.Path, Line: b.StartLine + i, Match: m})
			}
		}
	}
	return out, nil
}

var secretRE = regexp.MustCompile(`SECRET_[A-Z0-9]+`)

func secretDet() detector.Detector { return regexDetector{name: "fake", re: secretRE} }

func shaOf(cs []history.Commit, i int) string { return cs[i].Hash.String() }
