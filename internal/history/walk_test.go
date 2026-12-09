package history

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/atalaia/internal/detector"
)

func TestCommits_OldestFirstAcrossBranches(t *testing.T) {
	b := makeBundle(t, []commitStep{
		{Files: map[string]string{"a.txt": "one\n"}},
		{Branch: "feat", Files: map[string]string{"f.txt": "feat\n"}},
		{Branch: "main", Files: map[string]string{"a.txt": "one\ntwo\n"}},
		{Merge: "feat"},
	})
	r := openTest(t, b)
	cs, err := r.Commits(100)
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 4 {
		t.Fatalf("got %d commits, want 4", len(cs))
	}
	pos := map[string]int{}
	for i, c := range cs {
		if _, dup := pos[c.Hash.String()]; dup {
			t.Fatalf("commit %s listed twice", c.Hash)
		}
		pos[c.Hash.String()] = i
	}
	merges := 0
	for _, c := range cs {
		obj, err := r.commit(c.Hash)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range obj.ParentHashes {
			if pos[p.String()] >= pos[c.Hash.String()] {
				t.Fatalf("parent %s not before child %s", p, c.Hash)
			}
		}
		if c.Merge {
			merges++
		}
	}
	if merges != 1 {
		t.Fatalf("merges = %d, want 1", merges)
	}
}

func TestCommits_Cap(t *testing.T) {
	b := makeBundle(t, []commitStep{
		{Files: map[string]string{"a.txt": "1\n"}},
		{Files: map[string]string{"a.txt": "2\n"}},
		{Files: map[string]string{"a.txt": "3\n"}},
	})
	_, err := openTest(t, b).Commits(2)
	if !errors.Is(err, ErrTooManyCommits) {
		t.Fatalf("err = %v, want ErrTooManyCommits", err)
	}
}

func TestDiff_PrefixesPaths(t *testing.T) {
	b := makeBundle(t, []commitStep{
		{Files: map[string]string{"a.txt": "one\n"}},
		{Files: map[string]string{"a.txt": "one\ntwo\n"}},
	})
	r := openTest(t, b)
	cs, _ := r.Commits(10)
	c := cs[1]
	d, skipped, err := r.Diff(c, 1<<20)
	if err != nil || skipped {
		t.Fatalf("err=%v skipped=%v", err, skipped)
	}
	sha := c.Hash.String()
	if !strings.Contains(string(d), "+++ b/"+sha+"/a.txt") {
		t.Fatalf("diff lacks prefixed path:\n%s", d)
	}
	blocks := detector.WalkDiff(d)
	if len(blocks) != 1 {
		t.Fatalf("blocks = %+v", blocks)
	}
	gotSHA, path, ok := SplitPath(blocks[0].Path)
	if !ok || gotSHA != sha || path != "a.txt" || blocks[0].StartLine != 2 || blocks[0].Content != "two" {
		t.Fatalf("block = %+v, split = %q %q %v", blocks[0], gotSHA, path, ok)
	}
}

func TestDiff_RootCommitAgainstEmptyTree(t *testing.T) {
	b := makeBundle(t, []commitStep{{Files: map[string]string{"a.txt": "one\ntwo\n", "d/b.txt": "x\n"}}})
	r := openTest(t, b)
	cs, _ := r.Commits(10)
	d, _, err := r.Diff(cs[0], 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, bl := range detector.WalkDiff(d) {
		_, p, _ := SplitPath(bl.Path)
		paths = append(paths, p+":"+bl.Content)
	}
	got := strings.Join(paths, "|")
	if got != "a.txt:one\ntwo|d/b.txt:x" {
		t.Fatalf("added = %q", got)
	}
}

func TestDiff_SkipsOversized(t *testing.T) {
	b := makeBundle(t, []commitStep{{Files: map[string]string{"big.txt": strings.Repeat("line of text\n", 200)}}})
	r := openTest(t, b)
	cs, _ := r.Commits(10)
	d, skipped, err := r.Diff(cs[0], 1024)
	if err != nil || !skipped || d != nil {
		t.Fatalf("err=%v skipped=%v len=%d", err, skipped, len(d))
	}
}

func TestDiff_SkipsBinary(t *testing.T) {
	b := makeBundle(t, []commitStep{{Files: map[string]string{"bin.dat": "a\x00b\x00c\n", "a.txt": "text\n"}}})
	r := openTest(t, b)
	cs, _ := r.Commits(10)
	d, _, err := r.Diff(cs[0], 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(d), "bin.dat") && strings.Contains(string(d), "\x00") {
		t.Fatalf("binary content in diff:\n%q", d)
	}
	if !strings.Contains(string(d), "+text") {
		t.Fatalf("text file missing:\n%s", d)
	}
}

func TestDiff_MergeAgainstFirstParent(t *testing.T) {
	b := makeBundle(t, []commitStep{
		{Files: map[string]string{"a.txt": "base\n"}},
		{Branch: "feat", Files: map[string]string{"a.txt": "feat\n"}},
		{Branch: "main", Files: map[string]string{"a.txt": "main\n"}},
		{Merge: "feat", Files: map[string]string{"a.txt": "resolved SECRET_M\n"}},
	})
	r := openTest(t, b)
	cs, _ := r.Commits(10)
	last := cs[len(cs)-1]
	if !last.Merge {
		t.Fatal("last commit is not the merge")
	}
	d, _, err := r.Diff(last, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(d), "+resolved SECRET_M") {
		t.Fatalf("merge diff lacks resolution:\n%s", d)
	}
}

func TestSplitPath_Rejects(t *testing.T) {
	for _, p := range []string{"a.txt", "short/a.txt", strings.Repeat("z", 40) + "/a.txt", strings.Repeat("a", 40)} {
		if _, _, ok := SplitPath(p); ok {
			t.Errorf("SplitPath(%q) ok", p)
		}
	}
}

func TestDiff_SizeCheckedOnBlobsNotOutput(t *testing.T) {
	big := strings.Repeat("vendored line\n", 250000) // ~3.5 MB
	b := makeBundle(t, []commitStep{
		{Files: map[string]string{"v.txt": big}},
		{Files: map[string]string{"v.txt": big + "one more\n"}},
	})
	r := openTest(t, b)
	cs, _ := r.Commits(10)
	// The second commit's diff is a few lines, but it needs two 3.5 MB
	// blobs read and diffed: past 4x a 1 MiB cap, skip without diffing.
	_, skipped, err := r.Diff(cs[1], 1<<20)
	if err != nil || !skipped {
		t.Fatalf("err=%v skipped=%v, want skipped", err, skipped)
	}
}

func TestDiff_EscapesControlCharPaths(t *testing.T) {
	evil := "a\n+++ b:" + strings.Repeat("0", 40) + ":fake.txt"
	b := makeBundle(t, []commitStep{{Files: map[string]string{evil: "SECRET_X\n", "ok.txt": "fine\n"}}})
	r := openTest(t, b)
	cs, _ := r.Commits(10)
	d, _, err := r.Diff(cs[0], 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	// The file is still scanned; its name can't forge a header line.
	if !strings.Contains(string(d), "+SECRET_X") {
		t.Fatalf("content of the oddly named file is missing:\n%s", d)
	}
	for _, line := range strings.Split(string(d), "\n") {
		if strings.HasPrefix(line, "+++ b:") {
			t.Fatalf("forged header line %q", line)
		}
	}
	adds, _, err := r.Added(cs[0], 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, f := range adds {
		paths = append(paths, f.Path)
	}
	want := "a\\x0a+++ b:" + strings.Repeat("0", 40) + ":fake.txt"
	if !strings.Contains(strings.Join(paths, "|"), want) {
		t.Fatalf("paths = %q, want escaped %q", paths, want)
	}
	found := false
	for _, bl := range detector.WalkDiff(d) {
		_, p, _ := SplitPath(bl.Path)
		if p == want && bl.Content == "SECRET_X" {
			found = true
		}
	}
	if !found {
		t.Fatalf("WalkDiff paths disagree with Added: %+v", detector.WalkDiff(d))
	}
}

func TestDiff_DissimilarLargeFilesAreFast(t *testing.T) {
	gen := func(seed int) string {
		var b strings.Builder
		x := uint32(seed)
		for b.Len() < 1500000 {
			for j := 0; j < 8; j++ {
				x = x*1664525 + 1013904223
				b.WriteByte(byte('a' + x>>27%26))
			}
			b.WriteByte('\n')
		}
		return b.String()
	}
	b := makeBundle(t, []commitStep{
		{Files: map[string]string{"f.txt": gen(1)}},
		{Files: map[string]string{"f.txt": gen(2)}},
	})
	r := openTest(t, b)
	cs, _ := r.Commits(10)
	done := make(chan error, 1)
	go func() { _, _, err := r.Added(cs[1], 1<<20); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Added took over 5s on dissimilar files")
	}
}

func TestAdded_Structured(t *testing.T) {
	b := makeBundle(t, []commitStep{
		{Files: map[string]string{"a.txt": "1\n2\n3\n4\n"}},
		{Files: map[string]string{"a.txt": "1\nnew2\n3\n4\nnew5\n", "b.txt": "++ b/x\n"}},
	})
	r := openTest(t, b)
	cs, _ := r.Commits(10)
	adds, skipped, err := r.Added(cs[1], 1<<20)
	if err != nil || skipped {
		t.Fatalf("err=%v skipped=%v", err, skipped)
	}
	got := map[string]string{}
	for _, f := range adds {
		var parts []string
		for _, bl := range f.Blocks {
			parts = append(parts, strconv.Itoa(bl.StartLine)+":"+bl.Content)
		}
		got[f.Path] = strings.Join(parts, "|")
	}
	if got["a.txt"] != "2:new2|5:new5" || got["b.txt"] != "1:++ b/x" || len(got) != 2 {
		t.Fatalf("added = %v", got)
	}
}

func TestDiff_UndiffableTreeIsTypedError(t *testing.T) {
	evil := "a\n+++ b/" + strings.Repeat("0", 40) + "/fake.txt"
	b := makeBundle(t, []commitStep{{Files: map[string]string{evil: "SECRET_X\n"}}})
	r := openTest(t, b)
	cs, _ := r.Commits(10)
	if _, _, err := r.Diff(cs[0], 1<<20); err != nil && !errors.Is(err, ErrUndiffable) {
		t.Fatalf("err = %v, want nil or ErrUndiffable", err)
	} else if err == nil {
		d, _, _ := r.Diff(cs[0], 1<<20)
		if strings.Contains(string(d), "fake.txt") {
			t.Fatalf("injected header reached the diff:\n%s", d)
		}
	}
	if _, _, err := r.Added(cs[0], 1<<20); err != nil && !errors.Is(err, ErrUndiffable) {
		t.Fatalf("Added err = %v", err)
	}
}

func TestEscapePath_Injective(t *testing.T) {
	a, b := escapePath("a\n"), escapePath(`a\x0a`)
	if a == b {
		t.Fatalf("escapePath collides: %q", a)
	}
	if escapePath("plain/path.go") != "plain/path.go" {
		t.Fatal("plain path changed")
	}
}
