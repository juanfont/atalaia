package sweeps

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/atalaia/internal/detector"
	"github.com/juanfont/atalaia/internal/types"
)

// realDetectors builds gitleaks plus trufflehog and kingfisher when they
// are installed.
func realDetectors(t *testing.T) []detector.Detector {
	t.Helper()
	g, err := detector.NewGitleaks(types.GitleaksConfig{})
	if err != nil {
		t.Fatal(err)
	}
	dets := []detector.Detector{g}
	if _, err := exec.LookPath("trufflehog"); err == nil {
		dets = append(dets, detector.NewTrufflehog(types.TrufflehogConfig{Binary: "trufflehog"}))
	}
	if _, err := exec.LookPath("kingfisher"); err == nil {
		dets = append(dets, detector.NewKingfisher(types.KingfisherConfig{Binary: "kingfisher", TmpDir: t.TempDir()}))
	}
	return dets
}

func generatedPEM(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
}

func randomPassword(t *testing.T) string {
	t.Helper()
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "Q" + hex.EncodeToString(b) + "z9"
}

// TestSweep_RealDetectors runs the real detector binaries when they are
// installed (CI's integration job installs them); gitleaks is always in
// process. The URL needs trufflehog or kingfisher.
func TestSweep_RealDetectors(t *testing.T) {
	key := generatedPEM(t)
	pw := randomPassword(t)
	url := "postgres://appuser:" + pw + "@db.internal.example:5432/app"
	repo, cs := openRepo(t, buildRepo(t, []step{
		{Files: map[string]string{"deploy/key.pem": "# deploy key\n" + key, "README.md": "app\n"}},
		{Files: map[string]string{"deploy/key.pem": "", "keys/old.pem": "# deploy key\n" + key, "app.env": "DATABASE_URL=" + url + "\n"}},
		{Files: map[string]string{"keys/old.pem": ""}},
	}))
	cfg := Config{MaxCommits: 100, MaxCommitDiffBytes: 1 << 20, MaxFindings: 100, MaxPromptTokens: 8000, DetectTimeout: 60 * time.Second}
	fs, st, err := Run(context.Background(), repo, realDetectors(t), &fakeAdj{}, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	var sawKey, sawURL bool
	for _, f := range fs {
		v := f.Value
		switch {
		case strings.Contains(v.Match, "PRIVATE KEY") || strings.Contains(key, v.Match):
			sawKey = true
			if v.Introduced.Commit.Hash != cs[0].Hash || v.Introduced.File != "deploy/key.pem" || f.InHead == nil || *f.InHead {
				t.Errorf("key finding at %s %s:%d in_head=%v, want first commit deploy/key.pem, history only",
					v.Introduced.Commit.Hash, v.Introduced.File, v.Introduced.Line, f.InHead)
			}
		case strings.Contains(v.Match, pw):
			sawURL = true
			if v.Introduced.Commit.Hash != cs[1].Hash || v.Introduced.File != "app.env" || v.Introduced.Line != 1 || f.InHead == nil || !*f.InHead {
				t.Errorf("URL finding at %s %s:%d in_head=%v, want second commit app.env:1, in HEAD",
					v.Introduced.Commit.Hash, v.Introduced.File, v.Introduced.Line, f.InHead)
			}
		default:
			t.Errorf("unexpected finding %q at %s:%d", v.Match[:min(12, len(v.Match))], v.Introduced.File, v.Introduced.Line)
		}
	}
	_, th := exec.LookPath("trufflehog")
	_, kf := exec.LookPath("kingfisher")
	urlDetector := th == nil || kf == nil
	if !sawKey || (urlDetector && !sawURL) {
		t.Fatalf("key found %v, URL found %v; stats %+v", sawKey, sawURL, st)
	}
	if st.Unlocated != 0 {
		t.Errorf("unlocated = %d", st.Unlocated)
	}
}
