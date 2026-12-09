// Package history reads an uploaded git bundle into object storage and
// walks its commits. It knows nothing about HTTP or detectors, so the
// sweep service and a future CLI share it.
//
// Atalaia never runs git on the result: the directory holds a packfile
// and its index, no config, HEAD file, hooks or working tree.
package history

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/go-git/go-billy/v5/osfs"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/cache"
	"github.com/go-git/go-git/v5/plumbing/format/packfile"
	"github.com/go-git/go-git/v5/plumbing/storer"
	"github.com/go-git/go-git/v5/storage/filesystem"
)

var (
	// ErrNotBundle: the input does not start with a git bundle signature.
	ErrNotBundle = errors.New("not a git bundle")
	// ErrPartialBundle: the bundle lists prerequisite commits, so its
	// history is incomplete.
	ErrPartialBundle = errors.New("partial bundle: it depends on commits it does not contain; create it with --all")
	// ErrNoCommits: no ref in the bundle resolves to a commit.
	ErrNoCommits = errors.New("bundle has no ref that points at a commit")
	// ErrObjectTooLarge: an object, or what a delta expands to, is over
	// the size limit. go-git inflates each object whole while indexing,
	// so its size, not the bundle's, bounds memory.
	ErrObjectTooLarge = errors.New("bundle holds an object over server.sweeps.max_object_bytes")
)

// DefaultMaxObjectBytes is Open's object size limit.
const DefaultMaxObjectBytes = 512 << 20

// maxHeaderLine bounds one header line; ref names are short.
const maxHeaderLine = 4096

// maxHeaderRefs bounds the number of refs in a header.
const maxHeaderRefs = 100000

type Ref struct {
	Name string
	Hash plumbing.Hash
}

// Header is a bundle's ref list. Head is zero when the bundle has no
// HEAD line.
type Header struct {
	Refs []Ref
	Head plumbing.Hash
}

// ReadHeader parses a v2 or v3 bundle header, leaving r positioned at
// the packfile.
func ReadHeader(r *bufio.Reader) (Header, error) {
	var h Header
	sig, err := readLine(r)
	if err != nil {
		return h, ErrNotBundle
	}
	if sig != "# v2 git bundle" && sig != "# v3 git bundle" {
		return h, ErrNotBundle
	}
	for {
		line, err := readLine(r)
		if err != nil {
			return h, fmt.Errorf("%w: truncated header", ErrNotBundle)
		}
		if line == "" {
			break
		}
		switch line[0] {
		case '@':
			continue
		case '-':
			return h, ErrPartialBundle
		}
		hash, name, ok := strings.Cut(line, " ")
		if !ok || len(hash) != 40 || !isHex(hash) || name == "" {
			return h, fmt.Errorf("%w: bad ref line", ErrNotBundle)
		}
		ref := Ref{Name: name, Hash: plumbing.NewHash(hash)}
		if name == "HEAD" {
			h.Head = ref.Hash
		}
		h.Refs = append(h.Refs, ref)
		if len(h.Refs) > maxHeaderRefs {
			return h, fmt.Errorf("%w: more than %d refs", ErrNotBundle, maxHeaderRefs)
		}
	}
	if len(h.Refs) == 0 {
		return h, fmt.Errorf("%w: no refs", ErrNotBundle)
	}
	return h, nil
}

func readLine(r *bufio.Reader) (string, error) {
	var b []byte
	for {
		chunk, isPrefix, err := r.ReadLine()
		if err != nil {
			return "", err
		}
		b = append(b, chunk...)
		if len(b) > maxHeaderLine {
			return "", errors.New("header line too long")
		}
		if !isPrefix {
			return string(b), nil
		}
	}
}

func isHex(s string) bool {
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// Repo is an indexed bundle. Tips are the distinct commits its refs
// resolve to, annotated tags peeled. SkippedRefs counts refs to trees,
// blobs, or objects missing from the pack.
type Repo struct {
	Storer      storer.EncodedObjectStorer
	Header      Header
	Tips        []plumbing.Hash
	SkippedRefs int
}

// Open is OpenLimited with DefaultMaxObjectBytes.
func Open(bundlePath, dir string) (*Repo, error) {
	return OpenLimited(bundlePath, dir, DefaultMaxObjectBytes)
}

// OpenLimited indexes the bundle at bundlePath into object storage
// under dir, after checking that no object, and nothing a delta expands
// to, is over maxObjectBytes. dir must exist; OpenLimited writes a
// packfile and its index there.
func OpenLimited(bundlePath, dir string, maxObjectBytes int64) (*Repo, error) {
	if err := checkObjectSizes(bundlePath, maxObjectBytes); err != nil {
		return nil, err
	}
	f, err := os.Open(bundlePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 1<<16)
	h, err := ReadHeader(br)
	if err != nil {
		return nil, err
	}
	st := filesystem.NewStorage(osfs.New(dir), cache.NewObjectLRUDefault())
	if err := packfile.UpdateObjectStorage(st, io.Reader(br)); err != nil {
		return nil, fmt.Errorf("reading packfile: %w", err)
	}
	r := &Repo{Storer: st, Header: h}
	seen := map[plumbing.Hash]bool{}
	for _, ref := range h.Refs {
		c, ok := peel(st, ref.Hash)
		if !ok {
			r.SkippedRefs++
			continue
		}
		if !seen[c] {
			seen[c] = true
			r.Tips = append(r.Tips, c)
		}
	}
	if len(r.Tips) == 0 {
		return nil, ErrNoCommits
	}
	return r, nil
}

// peel follows annotated tags to a commit.
func peel(st storer.EncodedObjectStorer, h plumbing.Hash) (plumbing.Hash, bool) {
	for i := 0; i < 16; i++ {
		o, err := st.EncodedObject(plumbing.AnyObject, h)
		if err != nil {
			return h, false
		}
		switch o.Type() {
		case plumbing.CommitObject:
			return h, true
		case plumbing.TagObject:
			t, err := decodeTag(o)
			if err != nil {
				return h, false
			}
			h = t
		default:
			return h, false
		}
	}
	return h, false
}

// checkObjectSizes reads every object header in the bundle's packfile,
// and the size header of every delta, without inflating anything whole.
func checkObjectSizes(bundlePath string, max int64) error {
	f, err := os.Open(bundlePath)
	if err != nil {
		return err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 1<<16)
	if _, err := ReadHeader(br); err != nil {
		return err
	}
	sc := packfile.NewScanner(br)
	_, n, err := sc.Header()
	if err != nil {
		return fmt.Errorf("reading packfile: %w", err)
	}
	for i := uint32(0); i < n; i++ {
		h, err := sc.NextObjectHeader()
		if err != nil {
			return fmt.Errorf("reading packfile: %w", err)
		}
		if h.Length > max {
			return ErrObjectTooLarge
		}
		if h.Type != plumbing.OFSDeltaObject && h.Type != plumbing.REFDeltaObject {
			continue
		}
		rc, err := sc.ReadObject()
		if err != nil {
			return fmt.Errorf("reading packfile: %w", err)
		}
		target, err := deltaTargetSize(rc)
		if err == nil {
			// Read to the end: the scanner can't skip what's left of a
			// stream it can't seek. The delta itself is under max.
			_, err = io.Copy(io.Discard, rc)
		}
		_ = rc.Close()
		if err != nil {
			return fmt.Errorf("reading packfile: %w", err)
		}
		if target > max {
			return ErrObjectTooLarge
		}
	}
	return nil
}

// deltaTargetSize reads a git delta's two leading size varints and
// returns the second: the size of the object the delta produces.
func deltaTargetSize(r io.Reader) (int64, error) {
	br := bufio.NewReaderSize(r, 32)
	var sizes [2]int64
	for i := range sizes {
		var v int64
		for shift := uint(0); ; shift += 7 {
			if shift > 56 {
				return 0, errors.New("delta size header too long")
			}
			c, err := br.ReadByte()
			if err != nil {
				return 0, err
			}
			v |= int64(c&0x7f) << shift
			if c&0x80 == 0 {
				break
			}
		}
		sizes[i] = v
	}
	return sizes[1], nil
}
