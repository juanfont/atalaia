package sweeps

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrepareDir_WipesOrphans(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sweeps")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Join(dir, "abc", "objects"), 0o700)
	_ = os.WriteFile(filepath.Join(dir, "abc", "bundle"), []byte("x"), 0o600)
	if err := PrepareDir(dir); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("left behind: %v", entries)
	}
}

func TestPrepareDir_RejectsLooseMode(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sweeps")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := PrepareDir(dir); err == nil {
		t.Fatal("0755 accepted")
	}
}

func TestPrepareDir_Missing(t *testing.T) {
	if err := PrepareDir(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Fatal("missing directory accepted")
	}
}

func TestFreeBytes(t *testing.T) {
	n, err := FreeBytes(t.TempDir())
	if err != nil || n <= 0 {
		t.Fatalf("free = %d, err = %v", n, err)
	}
}
