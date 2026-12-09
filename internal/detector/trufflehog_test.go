package detector

import (
	"bytes"
	"context"
	"os/exec"
	"testing"

	"github.com/juanfont/atalaia/internal/types"
)

func TestParseTrufflehogStream(t *testing.T) {
	diff := loadDiff(t, "multi_file.diff")
	jsonl := []byte(`{"DetectorName":"aws","Verified":true,"Raw":"AKIAIOSFODNN7EXAMPLE","SourceMetadata":{"Data":{"Stdin":{}}}}
some non-json garbage line
{"DetectorName":"postgres","Verified":false,"Raw":"postgresql://admin:s3cret@db.example.com:5432/prod"}
`)
	out := parseTrufflehogStream(bytes.NewReader(jsonl), diff)
	if len(out) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(out), out)
	}

	aws := out[0]
	if aws.DetectorType != "trufflehog" || aws.DetectorName != "aws" || !aws.Verified {
		t.Errorf("aws finding wrong shape: %+v", aws)
	}
	if aws.File != "src/db.py" || aws.Line != 14 {
		t.Errorf("aws finding (file,line)=(%q,%d), want (src/db.py, 14)", aws.File, aws.Line)
	}

	pg := out[1]
	if pg.DetectorName != "postgres" {
		t.Errorf("pg DetectorName=%q, want postgres", pg.DetectorName)
	}
	if pg.File != "src/db.py" || pg.Line != 12 {
		t.Errorf("pg finding (file,line)=(%q,%d), want (src/db.py, 12)", pg.File, pg.Line)
	}
	if pg.Verified {
		t.Errorf("pg.Verified=true, want false")
	}
}

func TestTrufflehog_Integration(t *testing.T) {
	if _, err := exec.LookPath("trufflehog"); err != nil {
		t.Skip("trufflehog not on PATH")
	}
	// Use the non-sentinel fixture: trufflehog (like gitleaks)
	// allowlists AKIAIOSFODNN7EXAMPLE as a documented AWS sample, so
	// scanning aws_sentinel.diff returns zero findings.
	th := NewTrufflehog(types.TrufflehogConfig{Binary: "trufflehog"})
	if _, err := th.Scan(context.Background(), loadDiff(t, "real_key.diff")); err != nil {
		t.Fatalf("Scan: %v", err)
	}
	// We don't assert a non-empty finding list: depending on the
	// trufflehog version, generic AWS-format keys may or may not be
	// emitted without verification. The check that matters is the
	// subprocess runs cleanly and produces parseable JSONL.
}

// trufflehog stdin rewrites connection URLs (default port added, path
// and query dropped) and returns multi-line values whole, so its Raw is
// often not a substring of any one diff line. Such findings used to
// ship with no file or line.
func TestParseTrufflehogStream_LocatesRewrittenValues(t *testing.T) {
	diff := []byte("diff --git a/app/db.py b/app/db.py\n--- /dev/null\n+++ b/app/db.py\n@@ -0,0 +1,3 @@\n" +
		"+import sqlalchemy\n" +
		"+engine = create_engine(\"postgresql://reporter:Birch%40Harbor@db.internal/metrics\")\n" +
		"+cache = \"redis://:Plain-pw@cache.internal\"\n" +
		"diff --git a/deploy/key.pem b/deploy/key.pem\n--- /dev/null\n+++ b/deploy/key.pem\n@@ -0,0 +1,4 @@\n" +
		"+# deploy\n" +
		"+-----BEGIN TEST KEY-----\n" +
		"+QUJDREVG\n" +
		"+-----END TEST KEY-----\n")
	jsonl := []byte(`{"DetectorName":"Postgres","Raw":"postgresql://reporter:Birch%40Harbor@db.internal:5432"}
{"DetectorName":"Redis","Raw":"redis://:Plain-pw@cache.internal:6379"}
{"DetectorName":"PrivateKey","Raw":"-----BEGIN TEST KEY-----\nQUJDREVG\n-----END TEST KEY-----\n"}
`)
	out := parseTrufflehogStream(bytes.NewReader(jsonl), diff)
	want := []struct {
		file string
		line int
	}{{"app/db.py", 2}, {"app/db.py", 3}, {"deploy/key.pem", 2}}
	if len(out) != len(want) {
		t.Fatalf("got %d findings, want %d", len(out), len(want))
	}
	for i, w := range want {
		if out[i].File != w.file || out[i].Line != w.line {
			t.Errorf("%s located at (%q, %d), want (%q, %d)", out[i].DetectorName, out[i].File, out[i].Line, w.file, w.line)
		}
	}
	if out[0].Match != "postgresql://reporter:Birch%40Harbor@db.internal:5432" {
		t.Errorf("match must stay trufflehog's value, got %q", out[0].Match)
	}
}
