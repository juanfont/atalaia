package detector

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"testing"

	"github.com/juanfont/atalaia/internal/types"
)

func generateTestPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: der,
	}))
}

func TestMapTreePath(t *testing.T) {
	root := "/run/atalaia-tree/req-123"
	got, ok := mapTreePath(root, "/run/atalaia-tree/req-123/src/db.py")
	if !ok || got != "src/db.py" {
		t.Fatalf("mapTreePath valid = (%q, %v), want (src/db.py, true)", got, ok)
	}

	bad := []string{
		"",
		root,
		"/run/atalaia-tree/req-1234/src/db.py", // prefix without separator
		"/etc/passwd",
		"/run/atalaia-tree/req-123/../other/a.py",
	}
	for _, p := range bad {
		if got, ok := mapTreePath(root, p); ok {
			t.Errorf("mapTreePath(%q, %q) = (%q, true), want false", root, p, got)
		}
	}
}

func TestParseTrufflehogTreeStream_DropsOutOfRootPaths(t *testing.T) {
	root := "/run/atalaia-tree/req-1"
	jsonl := []byte(
		`{"DetectorName":"AWS","Verified":false,"Raw":"AKIA1234ABCDEFGHIJKL","SourceMetadata":{"Data":{"Filesystem":{"file":"/run/atalaia-tree/req-1/a/b.env","line":7}}}}` + "\n" +
			`{"DetectorName":"AWS","Verified":false,"Raw":"AKIA1234ABCDEFGHIJKL","SourceMetadata":{"Data":{"Filesystem":{"file":"/etc/passwd","line":1}}}}` + "\n" +
			`{"DetectorName":"AWS","Verified":false,"Raw":"AKIA1234ABCDEFGHIJKL","SourceMetadata":{"Data":{"Filesystem":{"file":"/run/atalaia-tree/req-12/escape.env","line":2}}}}` + "\n",
	)
	findings, dropped := parseTrufflehogTreeStream(bytes.NewReader(jsonl), root)
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(findings), findings)
	}
	if dropped != 2 {
		t.Errorf("dropped = %d, want 2", dropped)
	}
	if findings[0].File != "a/b.env" || findings[0].Line != 7 {
		t.Errorf("finding location = (%q, %d), want (a/b.env, 7)", findings[0].File, findings[0].Line)
	}
}

func TestGitleaks_ScanTree_FiveCopiesExactLocations(t *testing.T) {
	g, err := NewGitleaks(types.GitleaksConfig{})
	if err != nil {
		t.Fatalf("NewGitleaks: %v", err)
	}
	pemKey := generateTestPEM(t)
	files := []TreeFile{
		{Path: "env/dev/key.pem", Content: []byte("# dev\n# line2\n" + pemKey)},
		{Path: "env/qa/key.pem", Content: []byte("# qa\n" + pemKey)},
		{Path: "env/stage/key.pem", Content: []byte(pemKey)},
		{Path: "env/prod/key.pem", Content: []byte("a\nb\nc\n" + pemKey)},
		{Path: "backup/key.pem", Content: []byte("# backup\n# 2\n# 3\n# 4\n" + pemKey)},
	}
	findings, err := g.ScanTree(context.Background(), TreeInput{Files: files})
	if err != nil {
		t.Fatalf("ScanTree: %v", err)
	}
	if len(findings) != 5 {
		t.Fatalf("got %d findings, want 5: %+v", len(findings), findings)
	}
	wantLine := map[string]int{
		"env/dev/key.pem":   3,
		"env/qa/key.pem":    2,
		"env/stage/key.pem": 1,
		"env/prod/key.pem":  4,
		"backup/key.pem":    5,
	}
	for _, f := range findings {
		if wantLine[f.File] != f.Line {
			t.Errorf("%s: line=%d, want %d", f.File, f.Line, wantLine[f.File])
		}
		delete(wantLine, f.File)
	}
	if len(wantLine) != 0 {
		t.Errorf("missing files: %v", wantLine)
	}
}

func TestTrufflehog_ScanTree_Integration(t *testing.T) {
	if _, err := exec.LookPath("trufflehog"); err != nil {
		t.Skip("trufflehog not on PATH")
	}

	dir := t.TempDir()
	pemKey := generateTestPEM(t)
	wantLine := map[string]int{
		"env/a/key.pem":    2,
		"env/b/key.pem":    3,
		"env/c/key.pem":    4,
		"env/d/key.pem":    5,
		"env/e/key.pem":    1,
		"fixtures/key.pem": 2,
	}
	for rel, startLine := range wantLine {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		var buf bytes.Buffer
		for i := 1; i < startLine; i++ {
			buf.WriteString("# padding line\n")
		}
		buf.WriteString(pemKey)
		if err := os.WriteFile(full, buf.Bytes(), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	// Exclude fixtures/ via detectors.trufflehog.exclude_paths so we verify
	// path allowlisting works natively in filesystem mode.
	excludeFile := filepath.Join(t.TempDir(), "exclude.txt")
	if err := os.WriteFile(excludeFile, []byte("fixtures/\n"), 0o600); err != nil {
		t.Fatalf("write exclude file: %v", err)
	}

	th := NewTrufflehog(types.TrufflehogConfig{
		Binary:       "trufflehog",
		ExcludePaths: excludeFile,
	})
	findings, err := th.ScanTree(context.Background(), TreeInput{Dir: dir})
	if err != nil {
		t.Fatalf("ScanTree: %v", err)
	}

	var gotFiles []string
	for _, f := range findings {
		if f.File == "fixtures/key.pem" {
			t.Errorf("allowlisted path %q produced a trufflehog finding", f.File)
		}
		if f.Line != wantLine[f.File] {
			t.Errorf("%s: multi-line PEM located at line %d, want first line %d", f.File, f.Line, wantLine[f.File])
		}
		gotFiles = append(gotFiles, f.File)
	}
	sort.Strings(gotFiles)
	wantFiles := []string{"env/a/key.pem", "env/b/key.pem", "env/c/key.pem", "env/d/key.pem", "env/e/key.pem"}
	if len(gotFiles) != len(wantFiles) {
		t.Fatalf("got files %v, want %v", gotFiles, wantFiles)
	}
	for i := range wantFiles {
		if gotFiles[i] != wantFiles[i] {
			t.Errorf("gotFiles[%d] = %q, want %q", i, gotFiles[i], wantFiles[i])
		}
	}
}

// trufflehog stdin rejects --exclude-paths ("unknown long flag"), so the
// path allowlist must reach the filesystem scan only. Passed through
// extra_args it broke every /check.
func TestTrufflehogArgs_ExcludePathsOnlyInTreeMode(t *testing.T) {
	th := NewTrufflehog(types.TrufflehogConfig{ExcludePaths: "/etc/atalaia/trufflehog-exclude.txt"})

	for _, a := range th.stdinArgs() {
		if a == "--exclude-paths" {
			t.Fatalf("stdin args carry --exclude-paths: %v", th.stdinArgs())
		}
	}

	args := th.treeArgs("/run/atalaia-tree/req-1")
	if args[0] != "filesystem" || args[len(args)-1] != "/run/atalaia-tree/req-1" {
		t.Fatalf("tree args = %v, want filesystem ... <dir>", args)
	}
	found := false
	for i, a := range args {
		if a == "--exclude-paths" && i+1 < len(args) && args[i+1] == "/etc/atalaia/trufflehog-exclude.txt" {
			found = true
		}
	}
	if !found {
		t.Fatalf("tree args lack --exclude-paths <file>: %v", args)
	}
}
