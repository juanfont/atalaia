//go:build measure

package history

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestMeasure reports sizes and timings for real bundles listed in
// MEASURE_BUNDLES (colon-separated paths). Run with -tags measure.
func TestMeasure(t *testing.T) {
	list := os.Getenv("MEASURE_BUNDLES")
	if list == "" {
		t.Skip("MEASURE_BUNDLES not set")
	}
	fmt.Println("| bundle | bundle MB | job dir MB | open s | commits | diff MB | skipped@1MiB | walk s | peak RSS MB |")
	for _, b := range strings.Split(list, ":") {
		st, err := os.Stat(b)
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		t0 := time.Now()
		r, err := Open(b, dir)
		if err != nil {
			t.Fatalf("%s: %v", b, err)
		}
		openS := time.Since(t0).Seconds()
		var dirBytes int64
		_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, _ error) error {
			if d != nil && !d.IsDir() {
				if i, err := d.Info(); err == nil {
					dirBytes += i.Size()
				}
			}
			return nil
		})
		t1 := time.Now()
		cs, err := r.Commits(10_000_000)
		if err != nil {
			t.Fatal(err)
		}
		var diffBytes int64
		skipped := 0
		for _, c := range cs {
			d, sk, err := r.Diff(c, 1<<20)
			if err != nil {
				t.Fatalf("%s: %v", c.Hash, err)
			}
			if sk {
				skipped++
			}
			diffBytes += int64(len(d))
		}
		walkS := time.Since(t1).Seconds()
		fmt.Printf("| %s | %.0f | %.0f | %.1f | %d | %.0f | %d | %.0f | %d |\n",
			filepath.Base(b), float64(st.Size())/1e6, float64(dirBytes)/1e6, openS,
			len(cs), float64(diffBytes)/1e6, skipped, walkS, peakRSSMB())
	}
}

func peakRSSMB() int {
	raw, _ := os.ReadFile("/proc/self/status")
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(l, "VmHWM:") {
			var kb int
			fmt.Sscanf(strings.TrimSpace(strings.TrimPrefix(l, "VmHWM:")), "%d", &kb)
			return kb / 1024
		}
	}
	return 0
}
