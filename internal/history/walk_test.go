package history

import (
	"errors"
	"strings"
	"testing"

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
