package history

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// commitStep is one commit in a test repository. An empty file value
// deletes the file. Branch switches (creating if needed) before the
// commit; Merge merges that branch into the current one instead of
// writing files.
type commitStep struct {
	Branch string
	Files  map[string]string
	Msg    string
	Tag    string
	Merge  string
}

func gitCmd(t *testing.T, dir string, args ...string) string {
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

// makeRepo builds a repository from steps and returns its directory.
func makeRepo(t *testing.T, steps []commitStep) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	gitCmd(t, dir, "init", "-q", "-b", "main")
	for i, s := range steps {
		if s.Branch != "" {
			if err := exec.Command("git", "-C", dir, "rev-parse", "--verify", "-q", "refs/heads/"+s.Branch).Run(); err == nil {
				gitCmd(t, dir, "checkout", "-q", s.Branch)
			} else {
				gitCmd(t, dir, "checkout", "-q", "-b", s.Branch)
			}
		}
		msg := s.Msg
		if msg == "" {
			msg = "c" + string(rune('0'+i))
		}
		if s.Merge != "" {
			cmd := exec.Command("git", "-C", dir, "merge", "-q", "--no-ff", "-m", msg, s.Merge)
			cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid", "GIT_CONFIG_GLOBAL=/dev/null")
			if out, err := cmd.CombinedOutput(); err != nil {
				// Conflict: resolve with the given files.
				_ = out
				writeFiles(t, dir, s.Files)
				gitCmd(t, dir, "add", "-A")
				gitCmd(t, dir, "commit", "-q", "--no-edit")
			} else if len(s.Files) > 0 {
				t.Fatalf("merge of %s had no conflict to resolve", s.Merge)
			}
		} else {
			writeFiles(t, dir, s.Files)
			gitCmd(t, dir, "add", "-A")
			gitCmd(t, dir, "commit", "-q", "--allow-empty", "-m", msg)
		}
		if s.Tag != "" {
			gitCmd(t, dir, "tag", "-a", "-m", "tag", s.Tag)
		}
	}
	return dir
}

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		p := filepath.Join(dir, name)
		if content == "" {
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// bundleRepo writes `git bundle create --all` of dir and returns its path.
func bundleRepo(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "repo.bundle")
	gitCmd(t, dir, "bundle", "create", "-q", p, "--all")
	return p
}

func makeBundle(t *testing.T, steps []commitStep) string {
	t.Helper()
	return bundleRepo(t, makeRepo(t, steps))
}

// openTest opens a bundle into a fresh directory.
func openTest(t *testing.T, bundle string) *Repo {
	t.Helper()
	r, err := Open(bundle, t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return r
}
