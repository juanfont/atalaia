package history

import (
	"bufio"
	"errors"
	"os"
	"strings"
	"testing"
)

const sha1 = "8a020648d7a4ee11d9937ddc1cc82ac5e7191550"
const sha2 = "c6c00fc37a2a5e2f3c1f0b1f9e6a9b6e1e6b2d11"

func TestReadHeader_V2(t *testing.T) {
	in := "# v2 git bundle\n" + sha1 + " refs/heads/main\n" + sha1 + " HEAD\n\nPACK"
	h, err := ReadHeader(bufio.NewReader(strings.NewReader(in)))
	if err != nil {
		t.Fatal(err)
	}
	if len(h.Refs) != 2 || h.Refs[0].Name != "refs/heads/main" || h.Refs[0].Hash.String() != sha1 {
		t.Fatalf("refs = %+v", h.Refs)
	}
	if h.Head.String() != sha1 {
		t.Fatalf("head = %s", h.Head)
	}
}

func TestReadHeader_V3Capabilities(t *testing.T) {
	in := "# v3 git bundle\n@object-format=sha1\n" + sha1 + " refs/heads/main\n\nPACK"
	h, err := ReadHeader(bufio.NewReader(strings.NewReader(in)))
	if err != nil {
		t.Fatal(err)
	}
	if len(h.Refs) != 1 || !h.Head.IsZero() {
		t.Fatalf("header = %+v", h)
	}
}

func TestReadHeader_PartialRefused(t *testing.T) {
	in := "# v2 git bundle\n-" + sha2 + " older\n" + sha1 + " refs/heads/main\n\nPACK"
	_, err := ReadHeader(bufio.NewReader(strings.NewReader(in)))
	if !errors.Is(err, ErrPartialBundle) {
		t.Fatalf("err = %v, want ErrPartialBundle", err)
	}
}

func TestReadHeader_NotBundle(t *testing.T) {
	_, err := ReadHeader(bufio.NewReader(strings.NewReader("PK\x03\x04 zip file")))
	if !errors.Is(err, ErrNotBundle) {
		t.Fatalf("err = %v, want ErrNotBundle", err)
	}
}

func TestOpen_PeelsTagsSkipsTrees(t *testing.T) {
	dir := makeRepo(t, []commitStep{{Files: map[string]string{"a.txt": "one\n"}, Tag: "v1"}})
	tree := gitCmd(t, dir, "rev-parse", "HEAD^{tree}")
	gitCmd(t, dir, "update-ref", "refs/x/tree", tree)
	r := openTest(t, bundleRepo(t, dir))
	if len(r.Tips) != 1 {
		t.Fatalf("tips = %v, want the one commit (branch and peeled tag de-duplicated)", r.Tips)
	}
	if r.SkippedRefs != 1 {
		t.Fatalf("skipped = %d, want 1", r.SkippedRefs)
	}
}

func TestOpen_WritesNoGitMetadata(t *testing.T) {
	b := makeBundle(t, []commitStep{{Files: map[string]string{"a.txt": "one\n"}}})
	dir := t.TempDir()
	if _, err := Open(b, dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"config", "HEAD", "hooks", "index"} {
		if _, err := os.Stat(dir + "/" + name); err == nil {
			t.Errorf("%s exists in the object directory", name)
		}
	}
}

func TestOpen_NoCommits(t *testing.T) {
	dir := makeRepo(t, []commitStep{{Files: map[string]string{"a.txt": "one\n"}}})
	tree := gitCmd(t, dir, "rev-parse", "HEAD^{tree}")
	gitCmd(t, dir, "update-ref", "refs/x/tree", tree)
	b := bundleRepo(t, dir)
	// Rewrite the header to keep only the tree ref.
	raw, _ := os.ReadFile(b)
	i := strings.Index(string(raw), "\n\n")
	hdr := "# v2 git bundle\n" + tree + " refs/x/tree\n"
	_ = os.WriteFile(b, append([]byte(hdr), raw[i+1:]...), 0o600)
	_, err := Open(b, t.TempDir())
	if !errors.Is(err, ErrNoCommits) {
		t.Fatalf("err = %v, want ErrNoCommits", err)
	}
}

func TestOpenLimited_RefusesOversizedObject(t *testing.T) {
	b := makeBundle(t, []commitStep{{Files: map[string]string{"big.txt": strings.Repeat("x", 4096), "s.txt": "s\n"}}})
	_, err := OpenLimited(b, t.TempDir(), 1024)
	if !errors.Is(err, ErrObjectTooLarge) {
		t.Fatalf("err = %v, want ErrObjectTooLarge", err)
	}
	if _, err := OpenLimited(b, t.TempDir(), 1<<20); err != nil {
		t.Fatalf("within the cap: %v", err)
	}
}

func TestOpenLimited_RefusesOversizedDeltaTarget(t *testing.T) {
	base := strings.Repeat("abcdefghij0123456789\n", 300) // 6.3 KB
	b := makeBundle(t, []commitStep{
		{Files: map[string]string{"a.txt": base}},
		{Files: map[string]string{"a.txt": strings.Repeat(base, 8)}},
	})
	if _, err := OpenLimited(b, t.TempDir(), 16<<10); !errors.Is(err, ErrObjectTooLarge) {
		t.Fatalf("err = %v, want ErrObjectTooLarge for a 50 KB result", err)
	}
}

func TestDeltaTargetSize(t *testing.T) {
	// source size 300 (0xac 0x02), target size 70000 (0xf0 0xa2 0x04)
	n, err := deltaTargetSize(strings.NewReader("\xac\x02\xf0\xa2\x04rest"))
	if err != nil || n != 70000 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}
