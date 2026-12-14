package detector

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/juanfont/atalaia/internal/types"
)

// Output of kingfisher 2.22.0 `scan - --format jsonl`: one record per
// finding, then an audit record and a summary record, both skipped.
const kingfisher222JSONL = `{"rule":{"title":"AWS-ACCESS-TOKEN => [BETTERLEAKS.AWS-ACCESS-TOKEN]","name":"aws-access-token","id":"betterleaks.aws-access-token","description":"AWS key"},"finding":{"dependent_captures":{"AWS_SECRET_ACCESS_KEY":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"},"snippet":"AKIAIOSFODNN7EXAMPLE","fingerprint":"1","confidence":"high","entropy":"3.75","validation":{"outcome":"not_attempted","status":"Not Attempted","response":""},"language":"Unknown","line":7,"column_start":21,"column_end":40,"path":"/dev/shm/.tmpO1xYaz/stdin_input"}}
{"rule":{"name":"generic-api-key","id":"kingfisher.generic.1"},"finding":{"snippet":"ghp_validtoken0000000000000000000000000","validation":{"outcome":"active"},"line":3,"path":"/run/atalaia-tree/req-2/cfg/prod.yml"}}
{"audit":{"schema":"kingfisher.repository-audit.v1","summary":{"discovered":1}}}
{"findings":2,"successful_validations":0,"failed_validations":0,"skipped_validations":2,"rules_applied":606}
`

func TestParseKingfisherStream_222Schema(t *testing.T) {
	diff := loadDiff(t, "aws_sentinel.diff")
	out := parseKingfisherStream(strings.NewReader(kingfisher222JSONL), diff)
	if len(out) != 2 {
		t.Fatalf("got %d findings, want 2 (audit and summary records skipped): %+v", len(out), out)
	}
	a := out[0]
	if a.DetectorType != "kingfisher" || a.DetectorName != "aws-access-token" || a.Rule != "betterleaks.aws-access-token" {
		t.Errorf("rule fields: %+v", a)
	}
	if a.Match != "AKIAIOSFODNN7EXAMPLE" {
		t.Errorf("match = %q, want finding.snippet", a.Match)
	}
	// stdin line numbers count the diff text, not the file: the value
	// is placed by locating it in the diff, as trufflehog's are.
	if a.File != "example.py" || a.Line != 3 {
		t.Errorf("located at (%q, %d), want (example.py, 3)", a.File, a.Line)
	}
	if a.Verified {
		t.Errorf("not_attempted must not count as verified")
	}
	if !out[1].Verified {
		t.Errorf("validation outcome active must count as verified")
	}
}

func TestParseKingfisherTreeStream_222Schema(t *testing.T) {
	findings, dropped := parseKingfisherTreeStream(strings.NewReader(kingfisher222JSONL), "/run/atalaia-tree/req-2")
	// The first record's path is outside the request directory.
	if len(findings) != 1 || dropped != 1 {
		t.Fatalf("got (%d findings, %d dropped), want (1, 1): %+v", len(findings), dropped, findings)
	}
	if f := findings[0]; f.File != "cfg/prod.yml" || f.Line != 3 {
		t.Errorf("finding location = (%q, %d), want (cfg/prod.yml, 3)", f.File, f.Line)
	}
}

func TestKingfisherArgs(t *testing.T) {
	k := NewKingfisher(types.KingfisherConfig{
		Rules:        "/etc/atalaia/kingfisher-rules",
		Confidence:   "medium",
		RuleCacheDir: "/var/lib/atalaia/kingfisher-cache",
	})
	stdin := strings.Join(k.stdinArgs(), " ")
	for _, want := range []string{"scan - ", "--format jsonl", "--no-update-check", "--no-extract-archives", "--no-validate", "--rules-path /etc/atalaia/kingfisher-rules", "--confidence medium", "--rule-cache-dir /var/lib/atalaia/kingfisher-cache"} {
		if !strings.Contains(stdin+" ", want) {
			t.Errorf("stdin args %q lack %q", stdin, want)
		}
	}
	for _, gone := range []string{"--stdin", "--rules ", "--format json "} {
		if strings.Contains(stdin+" ", gone) {
			t.Errorf("stdin args %q carry %q, which kingfisher 2.22 rejects", stdin, gone)
		}
	}
	tree := k.treeArgs("/run/atalaia-tree/req-1")
	if tree[0] != "scan" || tree[1] != "/run/atalaia-tree/req-1" {
		t.Errorf("tree args = %v, want scan <dir> ...", tree)
	}
	// Only the uploaded files: never git history, even if a repository
	// appeared under the request directory.
	if !strings.Contains(strings.Join(tree, " "), "--git-history none") {
		t.Errorf("tree args %v lack --git-history none", tree)
	}

	k = NewKingfisher(types.KingfisherConfig{Validate: true})
	if strings.Contains(strings.Join(k.stdinArgs(), " "), "--no-validate") {
		t.Errorf("validate: true must drop --no-validate")
	}
}

// A stand-in binary records its arguments and TMPDIR, so the test can
// check the environment kingfisher gets without the real binary.
func fakeKingfisher(t *testing.T, exitCode int, stdout string) (bin, record string) {
	t.Helper()
	dir := t.TempDir()
	record = filepath.Join(dir, "record")
	out := filepath.Join(dir, "stdout")
	if err := os.WriteFile(out, []byte(stdout), 0o600); err != nil {
		t.Fatal(err)
	}
	bin = filepath.Join(dir, "kingfisher")
	script := "#!/bin/sh\necho \"TMPDIR=$TMPDIR\" > " + record + "\necho \"$@\" >> " + record + "\ncat > /dev/null\ncat " + out + "\nexit " + strconv.Itoa(exitCode) + "\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return bin, record
}

func TestKingfisherScan_ExitCodesAndTmpDir(t *testing.T) {
	diff := loadDiff(t, "aws_sentinel.diff")
	tmp := t.TempDir()

	// 200 with findings: success.
	bin, record := fakeKingfisher(t, 200, kingfisher222JSONL)
	k := NewKingfisher(types.KingfisherConfig{Binary: bin, TmpDir: tmp})
	out, err := k.Scan(context.Background(), diff)
	if err != nil || len(out) != 2 {
		t.Fatalf("exit 200 with findings: got (%d, %v), want (2, nil)", len(out), err)
	}
	rec, _ := os.ReadFile(record)
	if !strings.Contains(string(rec), "TMPDIR="+tmp+"\n") {
		t.Errorf("kingfisher must get TMPDIR=%s so stdin is copied to tmpfs, got %q", tmp, rec)
	}

	// 0 and nothing: clean.
	bin, _ = fakeKingfisher(t, 0, `{"findings":0}`+"\n")
	if out, err := NewKingfisher(types.KingfisherConfig{Binary: bin}).Scan(context.Background(), diff); err != nil || len(out) != 0 {
		t.Errorf("exit 0: got (%d, %v), want (0, nil)", len(out), err)
	}

	// 200 but nothing parsed: the output schema changed. An error, not
	// a silent clean scan.
	bin, _ = fakeKingfisher(t, 200, `{"something":"new"}`+"\n")
	if _, err := NewKingfisher(types.KingfisherConfig{Binary: bin}).Scan(context.Background(), diff); err == nil {
		t.Errorf("exit 200 with no parsed findings must be an error")
	}

	// 1: failure.
	bin, _ = fakeKingfisher(t, 1, "")
	if _, err := NewKingfisher(types.KingfisherConfig{Binary: bin}).Scan(context.Background(), diff); err == nil {
		t.Errorf("exit 1 must be an error")
	}
}

// Against the real binary: a diff and a tree holding a private key
// generated for this run. kingfisher skips AWS's documented example
// keys, and a fresh key keeps any real-looking credential out of the
// repository.
func TestKingfisher_Integration(t *testing.T) {
	if _, err := exec.LookPath("kingfisher"); err != nil {
		t.Skip("kingfisher not on PATH")
	}
	tmp := t.TempDir()
	k := NewKingfisher(types.KingfisherConfig{Binary: "kingfisher", TmpDir: tmp})
	pemKey := generateTestPEM(t)

	var diff bytes.Buffer
	diff.WriteString("diff --git a/deploy/key.pem b/deploy/key.pem\n--- /dev/null\n+++ b/deploy/key.pem\n")
	lines := strings.Split(strings.TrimSuffix("# deploy key\n"+pemKey, "\n"), "\n")
	diff.WriteString("@@ -0,0 +1," + strconv.Itoa(len(lines)) + " @@\n")
	for _, l := range lines {
		diff.WriteString("+" + l + "\n")
	}
	out, err := k.Scan(context.Background(), diff.Bytes())
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	var found bool
	for _, f := range out {
		if strings.HasPrefix(f.Match, "-----BEGIN") && f.File == "deploy/key.pem" && f.Line == 2 {
			found = true
		}
	}
	if !found {
		t.Fatalf("real kingfisher did not report the key at deploy/key.pem:2: %+v", out)
	}
	if entries, _ := os.ReadDir(tmp); len(entries) != 0 {
		t.Errorf("kingfisher left %d entries in TMPDIR", len(entries))
	}

	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "deploy"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "deploy", "key.pem"), []byte("# deploy key\n"+pemKey), 0o600); err != nil {
		t.Fatal(err)
	}
	tf, err := k.ScanTree(context.Background(), TreeInput{Dir: root})
	if err != nil {
		t.Fatalf("ScanTree: %v", err)
	}
	if len(tf) == 0 || tf[0].File != "deploy/key.pem" || tf[0].Line != 2 {
		t.Fatalf("ScanTree findings = %+v, want deploy/key.pem:2", tf)
	}
}

func TestKingfisherWarm(t *testing.T) {
	if _, err := exec.LookPath("kingfisher"); err != nil {
		t.Skip("kingfisher not on PATH")
	}
	// kingfisher refuses a rule cache with a group- or world-writable
	// directory in its path. Build one explicitly: where t.TempDir sits
	// differs between machines. Warm must report the refusal.
	open := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(open, "cache")
	if err := os.Mkdir(cache, 0o700); err != nil {
		t.Fatal(err)
	}
	k := NewKingfisher(types.KingfisherConfig{Binary: "kingfisher", RuleCacheDir: cache})
	res, err := k.Warm(context.Background())
	if err != nil {
		t.Fatalf("Warm: %v", err)
	}
	if res.CacheUsable {
		t.Errorf("a cache dir under world-writable /tmp must be reported unusable")
	}
}

// On stdin kingfisher scans the diff text, so a multi-line value comes
// back with each continuation line's "+" marker. The match must be the
// file's value, and it is located whole, where it starts.
func TestParseKingfisherStream_MultiLineDiffValue(t *testing.T) {
	diff := []byte("diff --git a/k.pem b/k.pem\n--- /dev/null\n+++ b/k.pem\n@@ -0,0 +1,4 @@\n" +
		"+# key\n+-----BEGIN TEST KEY-----\n+QUJDREVG\n+-----END TEST KEY-----\n")
	rec := `{"rule":{"name":"private-key","id":"betterleaks.private-key"},"finding":{"snippet":"-----BEGIN TEST KEY-----\n+QUJDREVG\n+-----END TEST KEY-----","line":6,"path":"/dev/shm/.tmpX/stdin_input"}}` + "\n"
	out := parseKingfisherStream(strings.NewReader(rec), diff)
	if len(out) != 1 {
		t.Fatalf("got %d findings, want 1", len(out))
	}
	if want := "-----BEGIN TEST KEY-----\nQUJDREVG\n-----END TEST KEY-----"; out[0].Match != want {
		t.Errorf("match = %q, want diff markers stripped: %q", out[0].Match, want)
	}
	if out[0].File != "k.pem" || out[0].Line != 2 {
		t.Errorf("located at (%q, %d), want (k.pem, 2)", out[0].File, out[0].Line)
	}
}

// kingfisher looks inside base64 too: the decoded value is placed on
// the line that encodes it.
func TestParseKingfisherStream_LocatesDecodedValues(t *testing.T) {
	const value = "demo-token-Zq7Lw2Xn9Rt4"
	diff := []byte(newFileDiff("demo/secret.yaml", "kind: Secret", "data: "+base64.StdEncoding.EncodeToString([]byte("token="+value))))
	rec := `{"rule":{"name":"Demo","id":"demo.1"},"finding":{"snippet":"` + value + `","path":"/tmp/x","line":7}}`
	out := parseKingfisherStream(strings.NewReader(rec), diff)
	if len(out) != 1 || out[0].File != "demo/secret.yaml" || out[0].Line != 2 {
		t.Fatalf("%+v", out)
	}
}
