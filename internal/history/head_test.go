package history

import (
	"context"
	"errors"
	"sort"
	"strings"
	"testing"
)

func TestEachHeadFile_EachBlobOnce(t *testing.T) {
	b := makeBundle(t, []commitStep{
		{Files: map[string]string{"a.txt": "one\n", "d/b.txt": "two\n", "copy.txt": "two\n", "bin.dat": "x\x00y"}},
		{Files: map[string]string{"a.txt": ""}},
	})
	r := openTest(t, b)
	var got []string
	ok, skipped, err := r.EachHeadFile(context.Background(), 1<<20, func(content string) error {
		got = append(got, content)
		return nil
	})
	if err != nil || !ok || skipped != 0 {
		t.Fatalf("ok=%v skipped=%d err=%v", ok, skipped, err)
	}
	sort.Strings(got)
	if strings.Join(got, "|") != "two\n|x\x00y" {
		t.Fatalf("contents = %q, want each distinct blob once, binary included", got)
	}
}

func TestEachHeadFile_CountsOversized(t *testing.T) {
	b := makeBundle(t, []commitStep{{Files: map[string]string{"big.txt": strings.Repeat("x", 4096), "s.txt": "s\n"}}})
	r := openTest(t, b)
	n := 0
	ok, skipped, err := r.EachHeadFile(context.Background(), 1024, func(string) error { n++; return nil })
	if err != nil || !ok || skipped != 1 || n != 1 {
		t.Fatalf("ok=%v skipped=%d calls=%d err=%v", ok, skipped, n, err)
	}
}

func TestEachHeadFile_Canceled(t *testing.T) {
	b := makeBundle(t, []commitStep{{Files: map[string]string{"a.txt": "a\n"}}})
	r := openTest(t, b)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := r.EachHeadFile(ctx, 1<<20, func(string) error { return nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestEachHeadFile_NoHead(t *testing.T) {
	dir := makeRepo(t, []commitStep{{Files: map[string]string{"a.txt": "one\n"}}})
	p := t.TempDir() + "/r.bundle"
	gitCmd(t, dir, "bundle", "create", "-q", p, "refs/heads/main")
	r := openTest(t, p)
	ok, _, err := r.EachHeadFile(context.Background(), 1<<20, func(string) error { return nil })
	if err != nil || ok {
		t.Fatalf("ok=%v err=%v, want ok=false", ok, err)
	}
}
