package detector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
)

// Finding is the canonical, detector-agnostic shape that every adapter
// emits. The (File, Line, Match) triple is the dedup key; FindingID
// hashes that triple and is the correlation key used across the API
// response and the LLM prompt.
type Finding struct {
	DetectorType string
	DetectorName string
	Rule         string
	File         string
	Line         int
	Match        string
	Verified     bool
}

// Detector is the contract every secret-scanner adapter implements.
type Detector interface {
	Name() string
	Scan(ctx context.Context, diff []byte) ([]Finding, error)
}

// TreeFile is one repository file in a tree scan request.
type TreeFile struct {
	Path    string
	Content []byte
}

// TreeInput bundles a materialized RAM-backed directory (for subprocess
// detectors) alongside the in-memory file contents (for in-process
// detectors).
type TreeInput struct {
	Dir   string
	Files []TreeFile
}

// TreeDetector is implemented by detectors that can scan a directory
// tree directly rather than a unified diff.
type TreeDetector interface {
	Detector
	ScanTree(ctx context.Context, in TreeInput) ([]Finding, error)
}

// mapTreePath strips rootDir from reported and returns the slash-separated
// repository path. Returns ("", false) if reported is empty or does not
// lie strictly inside rootDir.
func mapTreePath(rootDir, reported string) (string, bool) {
	if rootDir == "" || reported == "" {
		return "", false
	}
	cleanRoot := filepath.Clean(rootDir)
	cleanRep := filepath.Clean(reported)
	if !strings.HasPrefix(cleanRep, cleanRoot+string(filepath.Separator)) {
		return "", false
	}
	rel, err := filepath.Rel(cleanRoot, cleanRep)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", false
	}
	return filepath.ToSlash(rel), true
}

// inProcessDetector is an optional capability. A detector that reports
// InProcess() == true runs inside this process (no subprocess spawn)
// and is therefore exempt from the subprocess concurrency semaphore:
// gating it would only add queue latency for no resource benefit.
// Detectors that don't implement this are assumed to spawn a
// subprocess and are gated. See Run.
type inProcessDetector interface {
	InProcess() bool
}

// gated reports whether d should be bounded by the subprocess
// concurrency semaphore. In-process detectors run immediately;
// everything else (and anything that doesn't declare itself) is gated.
func gated(d Detector) bool {
	ip, ok := d.(inProcessDetector)
	return !ok || !ip.InProcess()
}

// FindingID returns the stable 12-hex-char ID for a (file, line, match)
// triple. Same triple across re-runs yields the same ID; opaque enough
// not to leak the match value.
func FindingID(f Finding) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%s", f.File, f.Line, f.Match)))
	return hex.EncodeToString(h[:])[:12]
}
