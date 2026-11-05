package llm

import (
	"context"
	"testing"

	"github.com/juanfont/atalaia/internal/detector"
)

const pairedYAML = "diff --git a/deploy/values.yaml b/deploy/values.yaml\n--- a/deploy/values.yaml\n+++ b/deploy/values.yaml\n@@ -40,2 +40,7 @@ backup:\n" +
	" backup:\n" +
	"   enabled: true\n" +
	"+  # Consumed by the uploader via $BACKUP_SECRET_KEY\n" +
	"+  credentials:\n" +
	"+    store:\n" +
	"+      access_key: backup-writer\n" +
	"+      secret_key: $BACKUP_SECRET_KEY\n"

func TestPairedAccessKeyID(t *testing.T) {
	idx := buildFileIndex([]byte(pairedYAML))
	if !pairedAccessKeyID(idx, "deploy/values.yaml", 45, "backup-writer") {
		t.Error("an access key with a secret_key sibling is an account identifier")
	}
	if pairedAccessKeyID(idx, "deploy/values.yaml", 46, "$BACKUP_SECRET_KEY") {
		t.Error("the secret half must never be treated as the identifier")
	}

	env := "diff --git a/.env.ci b/.env.ci\n--- a/.env.ci\n+++ b/.env.ci\n@@ -0,0 +1,3 @@\n" +
		"+AWS_ACCESS_KEY_ID=svc-ingest-reader\n+AWS_SECRET_ACCESS_KEY=${INGEST_SECRET}\n+AWS_REGION=eu-west-1\n"
	if !pairedAccessKeyID(buildFileIndex([]byte(env)), ".env.ci", 1, "svc-ingest-reader") {
		t.Error("AWS_ACCESS_KEY_ID next to AWS_SECRET_ACCESS_KEY is the identifier")
	}

	// An AWS-format key ID is left to adjudication even when paired.
	aws := "diff --git a/up.py b/up.py\n--- a/up.py\n+++ b/up.py\n@@ -0,0 +1,2 @@\n" +
		"+    aws_access_key_id=\"AKIA7QWERTYUIOPASDFG\",\n+    aws_secret_access_key=\"Lantern47Quay\",\n"
	if pairedAccessKeyID(buildFileIndex([]byte(aws)), "up.py", 1, "AKIA7QWERTYUIOPASDFG") {
		t.Error("a vendor-format access key ID must stay reportable")
	}

	// Azure storage names the secret itself an access key, with no
	// secret sibling. The rule must not fire.
	alone := "diff --git a/main.tf b/main.tf\n--- a/main.tf\n+++ b/main.tf\n@@ -0,0 +1,2 @@\n" +
		"+  account_name = \"stbackup\"\n+  access_key   = \"Q2hhbmdlZEF6dXJlS2V5RXhhbXBsZTQ3\"\n"
	if pairedAccessKeyID(buildFileIndex([]byte(alone)), "main.tf", 2, "Q2hhbmdlZEF6dXJlS2V5RXhhbXBsZTQ3") {
		t.Error("an access key with no secret sibling is left to the model")
	}
}

func TestAdjudicate_PairedAccessKeySkipsLLM(t *testing.T) {
	fc := &fakeClient{respond: func(ChatRequest) (ChatResponse, error) {
		t.Fatal("a paired access key must be decided without the LLM")
		return ChatResponse{}, nil
	}}
	a := newAdjudicator(t, fc)
	f := detector.DedupedFinding{ID: "ak", File: "deploy/values.yaml", Line: 45, Match: "backup-writer"}
	res, err := a.Adjudicate(context.Background(), []byte(pairedYAML), []detector.DedupedFinding{f})
	if err != nil {
		t.Fatal(err)
	}
	if v := res.Verdicts[0]; v.Verdict != VerdictDismissed || v.Confidence != 1 || v.Reason != accessKeyIDReason {
		t.Errorf("verdict = %+v, want a fixed dismissal", v)
	}
}

func TestShortCircuit_JDKDefaultKeystorePassword(t *testing.T) {
	v, ok := shortCircuit(detector.DedupedFinding{ID: "k", Match: "changeit"})
	if !ok || v.Verdict != VerdictDismissed {
		t.Errorf("changeit is the public JDK default, want dismissed, got %+v ok=%v", v, ok)
	}
	if _, ok := shortCircuit(detector.DedupedFinding{ID: "k", Match: "changeit-prod-47"}); ok {
		t.Error("only the exact default is a sentinel")
	}
}

func TestGround_KeystoreDefaultAndPairedAccessKey(t *testing.T) {
	keytool := "diff --git a/Containerfile b/Containerfile\n--- a/Containerfile\n+++ b/Containerfile\n@@ -10,0 +11,2 @@\n" +
		"+RUN keytool -delete -noprompt -cacerts -storepass changeit -alias legacyroot\n" +
		"+RUN keytool -importcert -noprompt -keystore /opt/app/tls.p12 -storepass Tamarind47Quay -file /tmp/app.crt\n"
	got, _ := Ground([]byte(keytool), []DeepCandidate{cand("changeit"), cand("Tamarind47Quay")}, nil)
	if len(got) != 1 || got[0].Match != "Tamarind47Quay" {
		t.Errorf("want only the non-default store password reported, got %+v", got)
	}
	if got, _ := Ground([]byte(pairedYAML), []DeepCandidate{cand("backup-writer")}, nil); len(got) != 0 {
		t.Errorf("a paired access key ID is not a discovery: %+v", got)
	}
}
