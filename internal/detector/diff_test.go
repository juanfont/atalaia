package detector

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadDiff(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "diffs", name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return b
}

func TestWalkDiff_SingleFile(t *testing.T) {
	blocks := WalkDiff(loadDiff(t, "aws_sentinel.diff"))
	if len(blocks) != 1 {
		t.Fatalf("blocks=%d, want 1: %+v", len(blocks), blocks)
	}
	b := blocks[0]
	if b.Path != "example.py" {
		t.Errorf("Path=%q, want example.py", b.Path)
	}
	// Hunk header is @@ -1,3 +1,5 @@; lines 1,2 are context, line 3 is
	// removed, then the first added line is new-file line 3.
	if b.StartLine != 3 {
		t.Errorf("StartLine=%d, want 3", b.StartLine)
	}
	if !strings.Contains(b.Content, "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("Content missing AWS sentinel: %q", b.Content)
	}
	if !strings.Contains(b.Content, "wJalrXUtnFEMI") {
		t.Errorf("Content missing AWS secret: %q", b.Content)
	}
}

func TestWalkDiff_MultiFile(t *testing.T) {
	blocks := WalkDiff(loadDiff(t, "multi_file.diff"))
	// Expect: one block in src/db.py and one block in README.md.
	// The /dev/null deletion contributes nothing.
	if len(blocks) != 2 {
		t.Fatalf("blocks=%d, want 2", len(blocks))
	}

	byPath := map[string]AddedBlock{}
	for _, b := range blocks {
		byPath[b.Path] = b
	}
	db, ok := byPath["src/db.py"]
	if !ok {
		t.Fatalf("missing src/db.py block; got %+v", blocks)
	}
	// Hunk @@ -10,3 +10,5 @@: context line at 10, blank at 11,
	// removed (no advance), added DSN at 12.
	if db.StartLine != 12 {
		t.Errorf("src/db.py StartLine=%d, want 12", db.StartLine)
	}
	if !strings.Contains(db.Content, "postgresql://admin:s3cret@db.example.com") {
		t.Errorf("src/db.py missing DSN: %q", db.Content)
	}

	readme, ok := byPath["README.md"]
	if !ok {
		t.Fatalf("missing README.md block")
	}
	if readme.StartLine != 1 {
		t.Errorf("README.md StartLine=%d, want 1", readme.StartLine)
	}
}

func TestLocateInDiff(t *testing.T) {
	diff := loadDiff(t, "multi_file.diff")
	file, line := locateInDiff(diff, "AKIAIOSFODNN7EXAMPLE")
	if file != "src/db.py" {
		t.Errorf("file=%q, want src/db.py", file)
	}
	// AWS_KEY follows DSN+blank line, so it's two lines below the DSN start (12 + 2 = 14).
	if line != 14 {
		t.Errorf("line=%d, want 14", line)
	}

	if file, line := locateInDiff(diff, "no-such-secret"); file != "" || line != 0 {
		t.Errorf("expected empty result for missing needle, got (%q, %d)", file, line)
	}
}

// A content line that starts with "++ " is written "+++ " in a diff.
// Inside a hunk that still has lines to read, it is content, not a new
// file header, or a file's content could reassign later lines to any
// path it names.
func TestWalkDiff_HeaderLookalikesInsideHunkAreContent(t *testing.T) {
	diff := "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1,2 +1,4 @@\n line0\n-old\n+line1\n+++ b/evil.txt\n--- a/evil.txt\n+tok=SECRET_Z\n"
	// The hunk has 2 old lines (line0, old) and 4 new (line0, line1,
	// "++ b/evil.txt", "tok=SECRET_Z"); "--- a/evil.txt" can't fit the
	// old count, so it is past the hunk and starts nothing valid.
	blocks := WalkDiff([]byte(diff))
	if len(blocks) == 0 || blocks[0].Path != "a.txt" {
		t.Fatalf("blocks = %+v", blocks)
	}
	if blocks[0].StartLine != 2 || !strings.HasPrefix(blocks[0].Content, "line1\n++ b/evil.txt") {
		t.Fatalf("block 0 = %+v", blocks[0])
	}
	if f, _ := LocateInDiff([]byte(diff), "SECRET_Z"); f != "a.txt" {
		t.Fatalf("SECRET_Z attributed to %q, want a.txt", f)
	}
	for _, b := range blocks {
		if b.Path == "evil.txt" {
			t.Fatalf("content line became a header: %+v", blocks)
		}
	}
}

func TestWalkDiff_PlusPlusPlusContentKeepsFile(t *testing.T) {
	diff := "diff --git a/a.txt b/a.txt\n--- /dev/null\n+++ b/a.txt\n@@ -0,0 +1,3 @@\n+line1\n+++ b/evil.txt\n+SECRET_Z\n"
	blocks := WalkDiff([]byte(diff))
	if len(blocks) != 1 || blocks[0].Path != "a.txt" || blocks[0].Content != "line1\n++ b/evil.txt\nSECRET_Z" {
		t.Fatalf("blocks = %+v", blocks)
	}
	if f, l := LocateInDiff([]byte(diff), "SECRET_Z"); f != "a.txt" || l != 3 {
		t.Fatalf("located at %s:%d, want a.txt:3", f, l)
	}
}
