package tree

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestValidatePath(t *testing.T) {
	valid := []string{
		"README.md",
		"src/db.py",
		"a/b/c/file.env",
		".github/workflows/ci.yml",
		".gitignore",
		"docs/.gitkeep",
		strings.Repeat("a/", MaxPathComponents-1) + "f",
		"dir with spaces/file-1_2.txt",
		"unicode/日本語.go",
	}
	for _, p := range valid {
		if err := ValidatePath(p); err != nil {
			t.Errorf("ValidatePath(%q) = %v, want nil", p, err)
		}
	}

	invalid := []struct {
		name string
		path string
	}{
		{"empty", ""},
		{"absolute", "/etc/passwd"},
		{"dot", "."},
		{"dotdot", ".."},
		{"leading dot", "./a.txt"},
		{"leading dotdot", "../secret"},
		{"nested dotdot", "a/../b"},
		{"nested dot", "a/./b"},
		{"empty component", "a//b"},
		{"trailing slash", "a/b/"},
		{"root slash", "/"},
		{"nul byte", "a\x00b"},
		{"newline", "a\nb"},
		{"carriage return", "a\rb"},
		{"tab", "a\tb"},
		{"del char", "a\x7fb"},
		{"non utf8", "a/\xff/b"},
		// A .git component would make the request directory look like
		// a repository to the detectors, which then read git metadata
		// (alternates, packs) the client controls.
		{"git dir", ".git/config"},
		{"nested git dir", "vendor/lib/.git/HEAD"},
		{"git file", "sub/.git"},
		{"git dir case", ".GIT/config"},
		// Every component may become a directory: cap depth and length
		// so one path cannot create thousands of tmpfs inodes.
		{"too deep", strings.Repeat("a/", MaxPathComponents) + "f"},
		{"too long", strings.Repeat("x", MaxPathBytes+1)},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePath(tc.path)
			if err == nil {
				t.Fatalf("ValidatePath(%q) = nil, want error", tc.path)
			}
			if !errors.Is(err, ErrInvalidPath) {
				t.Errorf("ValidatePath(%q) error = %v, want ErrInvalidPath", tc.path, err)
			}
		})
	}
}

func TestOpen_RefusesNonTmpfs(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("tmpfs check is Linux-specific")
	}
	dir := t.TempDir()
	// Skip only if the test runner's /tmp happens to be mounted on tmpfs.
	if VerifyTmpfs(dir) == nil {
		t.Skip("t.TempDir() is on tmpfs in this environment")
	}
	if _, err := Open(dir); err == nil {
		t.Fatalf("Open(%q) succeeded on non-tmpfs directory; must refuse", dir)
	} else if !strings.Contains(err.Error(), "tmpfs") {
		t.Errorf("error = %q, want mention of tmpfs", err.Error())
	}
}

func TestOpen_CleansLeftoversAtStartup(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("tmpfs check is Linux-specific")
	}
	if VerifyTmpfs("/dev/shm") != nil {
		t.Skip("/dev/shm is not tmpfs in this environment")
	}
	base, err := os.MkdirTemp("/dev/shm", "atalaia-tree-test-*")
	if err != nil {
		t.Fatalf("MkdirTemp on /dev/shm: %v", err)
	}
	defer os.RemoveAll(base)

	leftover := filepath.Join(base, "req-crashed", "nested")
	if err := os.MkdirAll(leftover, 0o700); err != nil {
		t.Fatalf("create leftover: %v", err)
	}
	if err := os.WriteFile(filepath.Join(leftover, "secret.env"), []byte("SECRET=1"), 0o600); err != nil {
		t.Fatalf("write leftover: %v", err)
	}

	store, err := Open(base)
	if err != nil {
		t.Fatalf("Open(%q): %v", base, err)
	}
	entries, err := os.ReadDir(store.Dir())
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("expected startup cleanup to empty %q, still has %d entries", store.Dir(), len(entries))
	}
}

func TestRequestDir_WriteDuplicateConflictAndCleanup(t *testing.T) {
	base := t.TempDir()
	store, err := OpenUnchecked(base)
	if err != nil {
		t.Fatalf("OpenUnchecked: %v", err)
	}
	rd, err := store.NewRequestDir()
	if err != nil {
		t.Fatalf("NewRequestDir: %v", err)
	}

	if err := rd.WriteFile("a/b.txt", []byte("hello")); err != nil {
		t.Fatalf("WriteFile valid: %v", err)
	}
	if err := rd.WriteFile("a/b.txt", []byte("dup")); !errors.Is(err, ErrPathConflict) {
		t.Errorf("duplicate path err = %v, want ErrPathConflict", err)
	}
	// File colliding with existing directory "a".
	if err := rd.WriteFile("a", []byte("collide")); !errors.Is(err, ErrPathConflict) {
		t.Errorf("file-over-dir err = %v, want ErrPathConflict", err)
	}
	// Directory colliding with existing file "a/b.txt".
	if err := rd.WriteFile("a/b.txt/child", []byte("collide")); !errors.Is(err, ErrPathConflict) {
		t.Errorf("dir-over-file err = %v, want ErrPathConflict", err)
	}

	// Verify permissions on created file and request dir.
	if fi, err := os.Stat(filepath.Join(rd.Root(), "a", "b.txt")); err != nil {
		t.Fatalf("stat written file: %v", err)
	} else if fi.Mode().Perm() != 0o600 {
		t.Errorf("file mode = %o, want 0600", fi.Mode().Perm())
	}

	root := rd.Root()
	if err := rd.Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Errorf("request dir %q still exists after Cleanup: %v", root, err)
	}
}

// Path caps bound one path; the directory cap bounds a request whose
// many short paths each add new directories.
func TestRequestDir_DirectoryCap(t *testing.T) {
	store, err := OpenUnchecked(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rd, err := store.NewRequestDir()
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Cleanup()
	rd.maxDirs = 3
	for i, p := range []string{"a/f", "b/f", "c/d/f"} {
		err := rd.WriteFile(p, []byte("x"))
		if i < 2 && err != nil {
			t.Fatalf("WriteFile(%q) = %v", p, err)
		}
		if i == 2 && !errors.Is(err, ErrTooManyDirs) {
			t.Fatalf("WriteFile(%q) = %v, want ErrTooManyDirs", p, err)
		}
	}
}
