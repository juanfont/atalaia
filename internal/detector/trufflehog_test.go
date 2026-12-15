package detector

import (
	"bytes"
	"context"
	"encoding/base64"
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

// A fallback must not land on a decoy: the same password on a line
// without the URL's host, or a different key with the same BEGIN line.
// Placing a finding on the wrong line hands the model the wrong context.
func TestParseTrufflehogStream_FallbacksIgnoreDecoys(t *testing.T) {
	diff := []byte("diff --git a/app/db.py b/app/db.py\n--- /dev/null\n+++ b/app/db.py\n@@ -0,0 +1,3 @@\n" +
		"+# example only: password = \"Plain-pw\"\n" +
		"+DEFAULT_ADMIN = \"admin\"\n" +
		"+cache = \"redis://:Plain-pw@cache.internal\"\n" +
		"diff --git a/deploy/key.pem b/deploy/key.pem\n--- /dev/null\n+++ b/deploy/key.pem\n@@ -0,0 +1,8 @@\n" +
		"+-----BEGIN TEST KEY-----\n" +
		"+REVDT1k=\n" +
		"+-----END TEST KEY-----\n" +
		"+\n" +
		"+-----BEGIN TEST KEY-----\n" +
		"+QUJDREVG\n" +
		"+-----END TEST KEY-----\n" +
		"+# end\n")
	jsonl := []byte(`{"DetectorName":"Redis","Raw":"redis://:Plain-pw@cache.internal:6379"}
{"DetectorName":"PrivateKey","Raw":"-----BEGIN TEST KEY-----\nQUJDREVG\n-----END TEST KEY-----\n"}
{"DetectorName":"Postgres","Raw":"postgresql://admin:admin@elsewhere.internal:5432"}
`)
	out := parseTrufflehogStream(bytes.NewReader(jsonl), diff)
	if len(out) != 3 {
		t.Fatalf("got %d findings, want 3", len(out))
	}
	if out[0].File != "app/db.py" || out[0].Line != 3 {
		t.Errorf("Redis located at (%q, %d), want the URL's line (app/db.py, 3), not the decoy", out[0].File, out[0].Line)
	}
	if out[1].File != "deploy/key.pem" || out[1].Line != 5 {
		t.Errorf("key located at (%q, %d), want the matching key (deploy/key.pem, 5), not the decoy", out[1].File, out[1].Line)
	}
	// Nothing in the diff holds this URL's host: no location beats a
	// wrong one ("admin" alone appears on line 2).
	if out[2].File != "" || out[2].Line != 0 {
		t.Errorf("unconfirmed URL located at (%q, %d), want none", out[2].File, out[2].Line)
	}
}

// trufflehog also looks inside base64 and reports the decoded value,
// which no line of the diff holds. It is placed on the line whose
// base64, standard or URL-safe, padded or not, decodes to it.
func TestParseTrufflehogStream_LocatesDecodedValues(t *testing.T) {
	const value = "demo-token-Zq7Lw2Xn9Rt4"
	plain := "{\"note\":\"~~??>>\",\"token\":\"" + value + "\"}"
	jsonl := []byte(`{"DetectorName":"Demo","DecoderName":"BASE64","Raw":"` + value + `"}`)
	for name, enc := range map[string]*base64.Encoding{"standard": base64.StdEncoding, "unpadded": base64.RawStdEncoding,
		"url": base64.URLEncoding, "unpadded url": base64.RawURLEncoding} {
		diff := []byte(newFileDiff("demo/other.yaml", "data: "+enc.EncodeToString([]byte("nothing of interest in here"))) +
			newFileDiff("demo/secret.yaml", "kind: Secret", "data: "+enc.EncodeToString([]byte(plain))))
		out := parseTrufflehogStream(bytes.NewReader(jsonl), diff)
		if len(out) != 1 || out[0].File != "demo/secret.yaml" || out[0].Line != 2 || out[0].Match != value {
			t.Errorf("%s: %+v", name, out)
		}
	}
	// In no line, encoded or not: no location beats a wrong one.
	if out := parseTrufflehogStream(bytes.NewReader(jsonl), []byte(newFileDiff("demo/a.txt", "nothing"))); len(out) != 1 || out[0].File != "" {
		t.Errorf("%+v", out)
	}
}

// trufflehog itself, on a URL only base64 holds and it rewrites.
func TestTrufflehog_DecodedValueHasALocation(t *testing.T) {
	if _, err := exec.LookPath("trufflehog"); err != nil {
		t.Skip("trufflehog not on PATH")
	}
	secret := "postgresql://demo:Birch-Harbor-42@db.demo.internal/metrics"
	diff := []byte(newFileDiff("demo/secret.yaml", "kind: Secret", "data: "+base64.StdEncoding.EncodeToString([]byte("url = "+secret+"\n"))))
	out, err := NewTrufflehog(types.TrufflehogConfig{Binary: "trufflehog"}).Scan(context.Background(), diff)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Skip("this trufflehog doesn't report it")
	}
	for _, f := range out {
		if f.File != "demo/secret.yaml" || f.Line != 2 {
			t.Errorf("%s at %q:%d", f.DetectorName, f.File, f.Line)
		}
	}
}

// What trufflehog reports from a deleted file or an unchanged line is
// seen there, its URLs rewritten or not, and nothing else is.
func TestTrufflehog_UnaddedValues(t *testing.T) {
	if _, err := exec.LookPath("trufflehog"); err != nil {
		t.Skip("trufflehog not on PATH")
	}
	url := "postgresql://demo:Birch-Harbor-42@db.demo.internal/metrics"
	for name, diff := range map[string]string{
		"deleted file":   "diff --git a/demo/old.env b/demo/old.env\ndeleted file mode 100644\n--- a/demo/old.env\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-# old\n-DB=" + url + "\n",
		"unchanged line": "diff --git a/demo/a.env b/demo/a.env\n--- a/demo/a.env\n+++ b/demo/a.env\n@@ -1,2 +1,3 @@\n DB=" + url + "\n+# a note\n # end\n",
	} {
		out, err := NewTrufflehog(types.TrufflehogConfig{Binary: "trufflehog"}).Scan(context.Background(), []byte(diff))
		if err != nil || len(out) == 0 {
			t.Fatalf("%s: %v %v", name, out, err)
		}
		unadded := Unadded([]byte(diff))
		for _, f := range out {
			if f.File != "" || !unadded(f.Match) {
				t.Errorf("%s: %s at %q, unadded %v", name, f.DetectorName, f.File, unadded(f.Match))
			}
		}
		if unadded("demo-nowhere-Hq2Ws5") {
			t.Errorf("%s: a value it doesn't hold", name)
		}
	}
}
