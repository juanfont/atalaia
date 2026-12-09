package sweeps

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/atalaia/internal/detector"
)

func cfgBig() DetectConfig {
	return DetectConfig{BatchBytes: 4 << 20, MaxCommitDiffBytes: 1 << 20, Timeout: 10 * time.Second}
}

func byMatch(vs []*Value) map[string]*Value {
	m := map[string]*Value{}
	for _, v := range vs {
		m[v.Match] = v
	}
	return m
}

func TestDetect_SameFileTwoCommitsOneBatch(t *testing.T) {
	r, cs := openRepo(t, buildRepo(t, []step{
		{Files: map[string]string{"a.txt": "SECRET_A\n"}},
		{Files: map[string]string{"a.txt": "SECRET_A\nSECRET_B\n"}},
	}))
	vs, st, err := Detect(context.Background(), r, cs, []detector.Detector{secretDet()}, cfgBig())
	if err != nil {
		t.Fatal(err)
	}
	if st.Batches != 1 {
		t.Fatalf("batches = %d, want 1", st.Batches)
	}
	m := byMatch(vs)
	a, b := m["SECRET_A"], m["SECRET_B"]
	if a == nil || b == nil || len(vs) != 2 {
		t.Fatalf("values = %v", vs)
	}
	if a.Introduced.Commit.Hash.String() != shaOf(cs, 0) || a.Introduced.File != "a.txt" || a.Introduced.Line != 1 {
		t.Fatalf("A introduced = %+v", a.Introduced)
	}
	if b.Introduced.Commit.Hash.String() != shaOf(cs, 1) || b.Introduced.File != "a.txt" || b.Introduced.Line != 2 {
		t.Fatalf("B introduced = %+v", b.Introduced)
	}
}

func TestDetect_ReportedOncePerValue(t *testing.T) {
	r, cs := openRepo(t, buildRepo(t, []step{
		{Files: map[string]string{"a.txt": "x SECRET_V\n"}},
		{Files: map[string]string{"b.txt": "copy SECRET_V\n"}},
		{Branch: "other", Files: map[string]string{"c.txt": "again SECRET_V\n"}},
	}))
	vs, _, err := Detect(context.Background(), r, cs, []detector.Detector{secretDet()}, cfgBig())
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 1 || vs[0].Introduced.Commit.Hash.String() != shaOf(cs, 0) {
		t.Fatalf("values = %+v", vs)
	}
}

func TestDetect_IntroducedBeforeFirstFlag(t *testing.T) {
	r, cs := openRepo(t, buildRepo(t, []step{
		{Files: map[string]string{"a.txt": "pad\nx SECRET_C\n"}},
		{Files: map[string]string{"a.txt": "pad\nkey=SECRET_C\n"}},
	}))
	d := regexDetector{name: "fake", re: secretRE, need: "key="}
	vs, _, err := Detect(context.Background(), r, cs, []detector.Detector{d}, cfgBig())
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 1 {
		t.Fatalf("values = %+v", vs)
	}
	v := vs[0]
	if v.FirstFlag.Commit.Hash.String() != shaOf(cs, 1) {
		t.Fatalf("first flag = %+v", v.FirstFlag)
	}
	if v.Introduced.Commit.Hash.String() != shaOf(cs, 0) || v.Introduced.Line != 2 {
		t.Fatalf("introduced = %+v", v.Introduced)
	}
}

func TestDetect_SkippedCommitStillSearched(t *testing.T) {
	big := strings.Repeat("filler line of vendored text\n", 80000) + "SECRET_D\n"
	r, cs := openRepo(t, buildRepo(t, []step{
		{Files: map[string]string{"vendor.txt": big}},
		{Files: map[string]string{"small.txt": "SECRET_D\n"}},
	}))
	vs, st, err := Detect(context.Background(), r, cs, []detector.Detector{secretDet()}, cfgBig())
	if err != nil {
		t.Fatal(err)
	}
	if st.CommitsSkipped != 1 {
		t.Fatalf("skipped = %d, want 1", st.CommitsSkipped)
	}
	if len(vs) != 1 || vs[0].Introduced.Commit.Hash.String() != shaOf(cs, 0) || vs[0].Introduced.File != "vendor.txt" {
		t.Fatalf("values = %+v", vs)
	}
}

func TestDetect_URLAndPasswordMerge(t *testing.T) {
	r, cs := openRepo(t, buildRepo(t, []step{
		{Files: map[string]string{"db.env": "DB=postgres://u:pw123@db/x\n"}},
	}))
	url := regexDetector{name: "url", re: regexp.MustCompile(`postgres://\S+`)}
	pw := regexDetector{name: "pw", re: regexp.MustCompile(`pw[0-9]+`)}
	vs, _, err := Detect(context.Background(), r, cs, []detector.Detector{url, pw}, cfgBig())
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 1 || vs[0].Match != "postgres://u:pw123@db/x" || len(vs[0].Detections) != 2 {
		t.Fatalf("values = %+v", vs)
	}
}

func TestDetect_BatchFailureFallsBackPerCommit(t *testing.T) {
	r, cs := openRepo(t, buildRepo(t, []step{
		{Files: map[string]string{"a.txt": "SECRET_E1\n"}},
		{Files: map[string]string{"b.txt": "SECRET_E2\n"}},
	}))
	d := regexDetector{name: "fake", re: secretRE, failMulti: true}
	vs, st, err := Detect(context.Background(), r, cs, []detector.Detector{d}, cfgBig())
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Unscanned) != 0 || len(vs) != 2 {
		t.Fatalf("unscanned = %v, values = %d", st.Unscanned, len(vs))
	}
	if st.DetectorErrors["fake"] != 1 {
		t.Fatalf("detector errors = %v, want the one batch failure counted", st.DetectorErrors)
	}
}

func TestDetect_MultilineValueLocated(t *testing.T) {
	r, cs := openRepo(t, buildRepo(t, []step{
		{Files: map[string]string{"k.pem": "head\nBEGIN\nSECRET_L1\nEND\n"}},
	}))
	re := regexp.MustCompile(`(?s)BEGIN\nSECRET_[A-Z0-9]+\nEND`)
	ml := multilineDetector{re: re}
	vs, _, err := Detect(context.Background(), r, cs, []detector.Detector{ml}, cfgBig())
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 1 || vs[0].Introduced.Line != 2 {
		t.Fatalf("values = %+v", vs)
	}
}

// multilineDetector matches across lines of one added block.
type multilineDetector struct{ re *regexp.Regexp }

func (multilineDetector) Name() string    { return "ml" }
func (multilineDetector) InProcess() bool { return true }
func (d multilineDetector) Scan(_ context.Context, diff []byte) ([]detector.Finding, error) {
	var out []detector.Finding
	for _, b := range detector.WalkDiff(diff) {
		if loc := d.re.FindStringIndex(b.Content); loc != nil {
			line := b.StartLine + strings.Count(b.Content[:loc[0]], "\n")
			out = append(out, detector.Finding{DetectorName: "ml", File: b.Path, Line: line, Match: b.Content[loc[0]:loc[1]]})
		}
	}
	return out, nil
}

// misplacingDetector reports the right value at a wrong path and line.
type misplacingDetector struct{}

func (misplacingDetector) Name() string    { return "misplace" }
func (misplacingDetector) InProcess() bool { return true }
func (misplacingDetector) Scan(_ context.Context, diff []byte) ([]detector.Finding, error) {
	if !strings.Contains(string(diff), "SECRET_Q") {
		return nil, nil
	}
	return []detector.Finding{{DetectorName: "misplace", File: "nowhere.txt", Line: 99, Match: "SECRET_Q"}}, nil
}

func TestDetect_UnplaceableFindingFallsBackToBatchCommit(t *testing.T) {
	r, cs := openRepo(t, buildRepo(t, []step{
		{Files: map[string]string{"a.txt": "pad\n"}},
		{Files: map[string]string{"b.txt": "x\ny SECRET_Q\n"}},
	}))
	vs, st, err := Detect(context.Background(), r, cs, []detector.Detector{misplacingDetector{}}, cfgBig())
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 1 || vs[0].FirstFlag.Commit.Hash.String() != shaOf(cs, 1) || vs[0].FirstFlag.File != "b.txt" || vs[0].FirstFlag.Line != 2 {
		t.Fatalf("values = %+v, stats = %+v", vs, st)
	}
}

func TestDetect_SameEscapedPathKeepsAllBlocks(t *testing.T) {
	r, cs := openRepo(t, buildRepo(t, []step{
		{Files: map[string]string{"a\nb": "SECRET_N1\n", `a\x0ab`: "SECRET_N2\n"}},
	}))
	vs, _, err := Detect(context.Background(), r, cs, []detector.Detector{secretDet()}, cfgBig())
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 2 {
		t.Fatalf("values = %+v", vs)
	}
}

// floodDetector reports n distinct values at a bogus path, so each needs
// the fallback search.
type floodDetector struct{ n int }

func (floodDetector) Name() string    { return "flood" }
func (floodDetector) InProcess() bool { return true }
func (d floodDetector) Scan(_ context.Context, diff []byte) ([]detector.Finding, error) {
	var out []detector.Finding
	for i := 0; i < d.n; i++ {
		out = append(out, detector.Finding{DetectorName: "flood", File: "bogus", Line: 1, Match: "NOPE_" + itoa(i) + "_xx"})
	}
	return out, nil
}

func TestDetect_FallbackSearchIsPerBatch(t *testing.T) {
	big := strings.Repeat("filler filler filler filler\n", 30000)
	var steps []step
	for i := 0; i < 5; i++ {
		steps = append(steps, step{Files: map[string]string{"f" + itoa(i) + ".txt": big + itoa(i) + "\n"}})
	}
	r, cs := openRepo(t, buildRepo(t, steps))
	start := time.Now()
	_, st, err := Detect(context.Background(), r, cs, []detector.Detector{floodDetector{n: 100000}}, cfgBig())
	if err != nil {
		t.Fatal(err)
	}
	if el := time.Since(start); el > 5*time.Second {
		t.Fatalf("Detect took %s with 100000 unplaceable findings per batch", el)
	}
	if st.Unlocated != 100000*st.Batches {
		t.Fatalf("unlocated = %d", st.Unlocated)
	}
}
