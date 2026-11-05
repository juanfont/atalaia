package llm

import (
	"strings"
	"testing"
	"time"
)

const twoFileDiff = `diff --git a/a.go b/a.go
--- a/a.go
+++ b/a.go
@@ -1,2 +1,4 @@
 package main
+const key = "AKIAIOSFODNN7EXAMPLE"
+const other = 1
-const gone = "removed-secret-value"
diff --git a/b.go b/b.go
--- a/b.go
+++ b/b.go
@@ -10,1 +10,2 @@
 var x int
+var y = "second-file-value"
`

func TestBuildDeepWindows_AddedLinesOnly(t *testing.T) {
	got, truncated := buildDeepWindows([]byte(twoFileDiff), 72000, 8)

	if truncated {
		t.Errorf("small diff must not truncate")
	}
	all := strings.Join(got, "\n")

	if !strings.Contains(all, `const key = "AKIAIOSFODNN7EXAMPLE"`) {
		t.Errorf("added line missing from windows:\n%s", all)
	}
	if !strings.Contains(all, "second-file-value") {
		t.Errorf("second file's added line missing:\n%s", all)
	}
	if strings.Contains(all, "removed-secret-value") {
		t.Errorf("removed line must never be scanned:\n%s", all)
	}
	if strings.Contains(all, "package main") {
		t.Errorf("context line must not be scanned:\n%s", all)
	}
	if !strings.Contains(all, "a.go") || !strings.Contains(all, "b.go") {
		t.Errorf("windows must name both files:\n%s", all)
	}
}

// One file per window, even when several would fit the token budget.
// Measured: when a window holds two files and the first carries
// anything credential-shaped, the model reports that and stops, so the
// second file's secret is never mentioned. Alone in a window the same
// secret is found every time.
func TestBuildDeepWindows_OneFilePerWindow(t *testing.T) {
	got, _ := buildDeepWindows([]byte(twoFileDiff), 72000, 8)

	if len(got) != 2 {
		t.Fatalf("want one window per file, got %d: %q", len(got), got)
	}
	for i, w := range got {
		if strings.Contains(w, "a.go") && strings.Contains(w, "b.go") {
			t.Errorf("window %d mixes two files, which crowds out the later one:\n%s", i, w)
		}
	}
}

func fillerDiff(lines int) string {
	var sb strings.Builder
	sb.WriteString("diff --git a/big.go b/big.go\n--- a/big.go\n+++ b/big.go\n@@ -1,1 +1,500 @@\n")
	for i := 0; i < lines; i++ {
		sb.WriteString("+// filler line with enough text to consume budget\n")
	}
	return sb.String()
}

func TestBuildDeepWindows_SplitsAcrossWindows(t *testing.T) {
	// 40 filler lines at a 150-token budget is roughly 4 windows, well
	// inside the cap, so this isolates splitting from truncation.
	got, truncated := buildDeepWindows([]byte(fillerDiff(40)), 150, 8)

	if len(got) < 2 {
		t.Fatalf("want the block split across windows, got %d", len(got))
	}
	if truncated {
		t.Errorf("8 windows is enough for 40 lines, should not truncate")
	}
	for i, w := range got {
		if !strings.Contains(w, "big.go") {
			t.Errorf("window %d lost its file header:\n%s", i, w)
		}
	}
}

func TestBuildDeepWindows_TruncatesAtMaxWindows(t *testing.T) {
	got, truncated := buildDeepWindows([]byte(fillerDiff(500)), 150, 2)

	if len(got) != 2 {
		t.Errorf("want exactly max_windows windows, got %d", len(got))
	}
	if !truncated {
		t.Error("dropping coverage must set truncated")
	}
}

func TestBuildDeepWindows_EmptyDiff(t *testing.T) {
	got, truncated := buildDeepWindows([]byte("diff --git a/x b/x\n"), 72000, 8)
	if len(got) != 0 {
		t.Errorf("no added lines means no windows, got %d", len(got))
	}
	if truncated {
		t.Error("nothing to scan is not truncation")
	}
}

// Every added line must land in some window. A packer that drops the
// tail would silently shrink coverage, which is the failure this whole
// feature exists to prevent.
func TestBuildDeepWindows_LosesNoAddedLine(t *testing.T) {
	got, truncated := buildDeepWindows([]byte(fillerDiff(200)), 150, 0)
	if truncated {
		t.Fatal("max_windows 0 means uncapped, should not truncate")
	}

	total := 0
	for _, w := range got {
		total += strings.Count(w, "// filler line")
	}
	if total != 200 {
		t.Errorf("packed %d added lines, want all 200", total)
	}
}

// A single added line longer than the window budget (a notebook output
// cell, a minified bundle) used to become one window of any size. A
// 240 KB line produced a 61k-token prompt and the backend rejected it
// with a 400, failing the whole deep read. Long lines are cut into
// overlapping pieces instead, so a value across a cut survives whole.
func TestBuildDeepWindows_SplitsOverlongLine(t *testing.T) {
	const budget = 1000
	secret := "postgres://etl:Cobalt-Fjord-82@warehouse.internal/raw"
	line := strings.Repeat("var q=r(s,t);u.v(w);", 2400) // 48 KB of minified-JS filler
	cut := budget * tokenChars / 2
	line = line[:cut-len(secret)/2] + secret + line[cut-len(secret)/2:]
	diff := "diff --git a/dist/app.min.js b/dist/app.min.js\n--- a/dist/app.min.js\n+++ b/dist/app.min.js\n@@ -0,0 +1,1 @@\n+" + line + "\n"

	windows, _ := buildDeepWindows([]byte(diff), budget, 0)
	if len(windows) < 2 {
		t.Fatalf("a 48 KB line must span several windows, got %d", len(windows))
	}
	found := false
	for i, w := range windows {
		if got := estimateTokens(w); got > budget {
			t.Errorf("window %d is %d tokens, over the %d budget", i, got, budget)
		}
		if !strings.HasPrefix(w, deepWindowHeader+"dist/app.min.js\n") {
			t.Errorf("window %d lost its file header", i)
		}
		found = found || strings.Contains(w, secret)
	}
	if !found {
		t.Error("a value straddling a cut must appear whole in some window")
	}
}

// Embedded binary data (a notebook's base64 PNG) is elided from deep
// windows: nothing in it reads as a credential, and reading it cost
// one model call per window. A 254 KB image took the deep read past
// six minutes. Short base64, such as an encoded secret, is kept.
func TestBuildDeepWindows_ElidesBinaryBlobs(t *testing.T) {
	blob := strings.Repeat("iVBORw0KGgoAAAANSUhEUgAAAoAAAAHgCAYAAAA10dzk", 2000) // ~88 KB
	encodedSecret := "Q29iYWx0LUZqb3JkLTgyCg=="
	diff := "diff --git a/nb.ipynb b/nb.ipynb\n--- a/nb.ipynb\n+++ b/nb.ipynb\n@@ -0,0 +1,2 @@\n" +
		"+      \"image/png\": \"" + blob + "\"\n" +
		"+  db_password_b64: " + encodedSecret + "\n"
	windows, _ := buildDeepWindows([]byte(diff), 4000, 0)
	all := strings.Join(windows, "")
	if len(windows) != 1 || strings.Contains(all, blob[:1000]) {
		t.Fatalf("an 88 KB blob must be elided into one small window, got %d windows", len(windows))
	}
	if !strings.Contains(all, "\"image/png\": \"") || !strings.Contains(all, "base64 data omitted") {
		t.Errorf("the surrounding text and an elision marker must remain: %q", all[:200])
	}
	if !strings.Contains(all, encodedSecret) {
		t.Error("short base64 such as an encoded secret must be kept")
	}
}

// A line of UTF-8 continuation bytes has no rune start to cut at. The
// splitter must still make progress instead of looping forever.
func TestSplitLongLine_InvalidUTF8Terminates(t *testing.T) {
	line := strings.Repeat("\x80", 10000)
	done := make(chan []string, 1)
	go func() { done <- splitLongLine(line, 1000, 256) }()
	select {
	case pieces := <-done:
		total := 0
		for _, p := range pieces {
			if p == "" {
				t.Fatal("empty piece")
			}
			total += len(p)
		}
		if total < len(line) {
			t.Errorf("pieces cover %d of %d bytes", total, len(line))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("splitLongLine did not terminate on invalid UTF-8")
	}
}
