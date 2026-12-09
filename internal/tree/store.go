// Package tree manages per-request RAM-backed scratch directories for
// POST /scan/tree. Secrets in a request must never touch persistent
// disk, so Open refuses any base directory that is not on tmpfs and
// removes leftovers from previous crashes before accepting work.
package tree

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ErrInvalidPath marks a rejected repository path from a client request.
var ErrInvalidPath = errors.New("invalid path")

// ErrTooManyDirs marks a request whose paths would create more
// directories than one request may. The API answers 413.
var ErrTooManyDirs = errors.New("too many directories")

const (
	// MaxPathComponents and MaxPathBytes cap one repository path. Every
	// component may become a directory, and tmpfs inodes cost RAM that
	// the tmpfs size limit does not bound.
	MaxPathComponents = 64
	MaxPathBytes      = 1024
	// DefaultMaxDirs caps the directories one request may create.
	DefaultMaxDirs = 10000
)

// ErrPathConflict marks a file path colliding with an existing file or
// directory in the same request (e.g. duplicate path, or both "a" and "a/b").
var ErrPathConflict = errors.New("path conflict")

// Store owns the tmpfs base directory for tree scan requests.
type Store struct {
	dir string
}

// Open verifies that dir exists, is a directory, and resides on tmpfs,
// then removes any leftover entries from a previous crash.
func Open(dir string) (*Store, error) {
	if dir == "" {
		return nil, errors.New("tree store: dir is empty")
	}
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("tree store: stat %q: %w", dir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("tree store: %q is not a directory", dir)
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, fmt.Errorf("tree store: resolve %q: %w", dir, err)
	}
	if err := VerifyTmpfs(resolved); err != nil {
		return nil, fmt.Errorf("tree store: %q: %w", dir, err)
	}
	if err := cleanDir(resolved); err != nil {
		return nil, fmt.Errorf("tree store: startup cleanup %q: %w", dir, err)
	}
	return &Store{dir: resolved}, nil
}

// OpenUnchecked creates a Store for dir without checking tmpfs. Intended
// only for tests on environments without a writable tmpfs.
func OpenUnchecked(dir string) (*Store, error) {
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}
	if err := cleanDir(resolved); err != nil {
		return nil, err
	}
	return &Store{dir: resolved}, nil
}

// Dir returns the resolved base directory path.
func (s *Store) Dir() string { return s.dir }

// cleanDir removes every child of dir, leaving dir itself intact.
func cleanDir(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// RequestDir is one request's isolated directory inside a Store.
type RequestDir struct {
	root    string
	seen    map[string]struct{}
	dirs    int
	maxDirs int
}

// NewRequestDir creates a fresh mode-0700 directory for one request.
func (s *Store) NewRequestDir() (*RequestDir, error) {
	root, err := os.MkdirTemp(s.dir, "req-*")
	if err != nil {
		return nil, fmt.Errorf("tree store: create request dir: %w", err)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		_ = os.RemoveAll(root)
		return nil, fmt.Errorf("tree store: chmod request dir: %w", err)
	}
	return &RequestDir{
		root:    root,
		seen:    map[string]struct{}{},
		maxDirs: DefaultMaxDirs,
	}, nil
}

// Root returns the absolute path of this request's directory.
func (r *RequestDir) Root() string { return r.root }

// Cleanup deletes the request directory and everything inside it. Safe
// to call more than once.
func (r *RequestDir) Cleanup() error {
	if r == nil || r.root == "" {
		return nil
	}
	return os.RemoveAll(r.root)
}

// ValidatePath enforces the repository path rules for /scan/tree:
//   - valid UTF-8, non-empty
//   - no NUL byte or control characters
//   - not absolute, no trailing slash, no empty components
//   - no "." or ".." components
//   - cleaned form equals the given form
//   - no ".git" component, in any case: it would make the request
//     directory a repository to the detectors, which then read git
//     metadata the client controls
//   - at most MaxPathBytes bytes and MaxPathComponents components
func ValidatePath(p string) error {
	if p == "" {
		return fmt.Errorf("%w: empty path", ErrInvalidPath)
	}
	if len(p) > MaxPathBytes {
		return fmt.Errorf("%w: path longer than %d bytes", ErrInvalidPath, MaxPathBytes)
	}
	if !utf8.ValidString(p) {
		return fmt.Errorf("%w: path is not valid UTF-8", ErrInvalidPath)
	}
	for _, r := range p {
		if r == 0 || r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return fmt.Errorf("%w: path contains control character", ErrInvalidPath)
		}
	}
	if strings.HasPrefix(p, "/") {
		return fmt.Errorf("%w: absolute path", ErrInvalidPath)
	}
	if strings.HasSuffix(p, "/") {
		return fmt.Errorf("%w: trailing slash", ErrInvalidPath)
	}
	if strings.Contains(p, "//") {
		return fmt.Errorf("%w: empty path component", ErrInvalidPath)
	}
	segs := strings.Split(p, "/")
	if len(segs) > MaxPathComponents {
		return fmt.Errorf("%w: more than %d path components", ErrInvalidPath, MaxPathComponents)
	}
	for _, seg := range segs {
		if seg == "" {
			return fmt.Errorf("%w: empty path component", ErrInvalidPath)
		}
		if seg == "." || seg == ".." {
			return fmt.Errorf("%w: disallowed path component %q", ErrInvalidPath, seg)
		}
		if strings.EqualFold(seg, ".git") {
			return fmt.Errorf("%w: .git paths are not scanned", ErrInvalidPath)
		}
	}
	if path.Clean(p) != p {
		return fmt.Errorf("%w: path is not clean", ErrInvalidPath)
	}
	return nil
}

// WriteFile validates relPath, checks for duplicates and escape, creates
// parent directories with mode 0700, and writes data with O_CREATE|O_EXCL|O_NOFOLLOW
// and mode 0600.
func (r *RequestDir) WriteFile(relPath string, data []byte) error {
	if err := ValidatePath(relPath); err != nil {
		return err
	}
	if _, dup := r.seen[relPath]; dup {
		return fmt.Errorf("%w: duplicate path %q", ErrPathConflict, relPath)
	}

	full := filepath.Join(r.root, filepath.FromSlash(relPath))
	if !isWithin(r.root, full) {
		return fmt.Errorf("%w: path escapes request directory", ErrInvalidPath)
	}

	parent := filepath.Dir(full)
	if err := r.mkdirAllSafe(parent); err != nil {
		return err
	}

	f, err := openFileExclusiveNoFollow(full, 0o600)
	if err != nil {
		if os.IsExist(err) || isDirConflict(err) {
			return fmt.Errorf("%w: %q collides with existing entry", ErrPathConflict, relPath)
		}
		return fmt.Errorf("create %q: %w", relPath, err)
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil {
		return fmt.Errorf("write %q: %w", relPath, werr)
	}
	if cerr != nil {
		return fmt.Errorf("close %q: %w", relPath, cerr)
	}
	r.seen[relPath] = struct{}{}
	return nil
}

// isWithin reports whether target is strictly inside root after cleaning.
func isWithin(root, target string) bool {
	cleanRoot := filepath.Clean(root)
	cleanTarget := filepath.Clean(target)
	rel, err := filepath.Rel(cleanRoot, cleanTarget)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return strings.HasPrefix(cleanTarget, cleanRoot+string(filepath.Separator))
}

// mkdirAllSafe creates every directory component between the request
// root and target with mode 0700, refusing symlinks or regular files
// along the way, and counts them against maxDirs.
func (r *RequestDir) mkdirAllSafe(target string) error {
	cleanRoot := filepath.Clean(r.root)
	cleanTarget := filepath.Clean(target)
	if cleanTarget == cleanRoot {
		return nil
	}
	rel, err := filepath.Rel(cleanRoot, cleanTarget)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return fmt.Errorf("%w: directory escapes request root", ErrInvalidPath)
	}
	cur := cleanRoot
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, seg)
		fi, err := os.Lstat(cur)
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: symlink in path", ErrInvalidPath)
			}
			if !fi.IsDir() {
				return fmt.Errorf("%w: path component is a file", ErrPathConflict)
			}
			continue
		}
		if !os.IsNotExist(err) {
			return err
		}
		if r.maxDirs > 0 && r.dirs >= r.maxDirs {
			return fmt.Errorf("%w: request creates more than %d directories", ErrTooManyDirs, r.maxDirs)
		}
		if err := os.Mkdir(cur, 0o700); err != nil {
			return err
		}
		r.dirs++
	}
	return nil
}
