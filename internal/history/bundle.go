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
)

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

// Open indexes the bundle at bundlePath into object storage under dir.
// dir must exist; Open writes a packfile and its index there.
func Open(bundlePath, dir string) (*Repo, error) {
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
