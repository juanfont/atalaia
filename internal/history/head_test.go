package history

import (
	"sort"
	"strings"
	"testing"
)

func TestEachHeadFile_ListsTextFiles(t *testing.T) {
	b := makeBundle(t, []commitStep{
		{Files: map[string]string{"a.txt": "one\n", "d/b.txt": "two\n", "bin.dat": "x\x00y"}},
		{Files: map[string]string{"a.txt": ""}},
	})
	r := openTest(t, b)
	var got []string
	ok, err := r.EachHeadFile(1<<20, func(path, content string) error {
		got = append(got, path+"="+content)
		return nil
	})
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	sort.Strings(got)
	if strings.Join(got, "|") != "d/b.txt=two\n" {
		t.Fatalf("files = %q", got)
	}
}

func TestEachHeadFile_NoHead(t *testing.T) {
	dir := makeRepo(t, []commitStep{{Files: map[string]string{"a.txt": "one\n"}}})
	p := t.TempDir() + "/r.bundle"
	gitCmd(t, dir, "bundle", "create", "-q", p, "refs/heads/main")
	r := openTest(t, p)
	ok, err := r.EachHeadFile(1<<20, func(string, string) error { return nil })
	if err != nil || ok {
		t.Fatalf("ok=%v err=%v, want ok=false", ok, err)
	}
}
