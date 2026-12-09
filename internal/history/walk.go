package history

import (
	"bytes"
	"container/heap"
	"errors"
	"strings"
	"time"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	fdiff "github.com/go-git/go-git/v5/plumbing/format/diff"
	"github.com/go-git/go-git/v5/plumbing/object"
)

// ErrTooManyCommits: the bundle holds more commits than allowed.
var ErrTooManyCommits = errors.New("bundle has more commits than server.sweeps.max_commits allows")

// Commit is one commit in walk order. When is the committer time.
type Commit struct {
	Hash  plumbing.Hash
	When  time.Time
	Merge bool
}

func (r *Repo) commit(h plumbing.Hash) (*object.Commit, error) {
	return object.GetCommit(r.Storer, h)
}

// Commits returns every commit reachable from the tips, each once,
// oldest first: parents always before children, committer time then
// hash breaking ties among commits that are ready at the same point.
func (r *Repo) Commits(max int) ([]Commit, error) {
	type node struct {
		c        Commit
		parents  []plumbing.Hash
		children []plumbing.Hash
		pending  int
	}
	nodes := map[plumbing.Hash]*node{}
	stack := append([]plumbing.Hash(nil), r.Tips...)
	for len(stack) > 0 {
		h := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if _, ok := nodes[h]; ok {
			continue
		}
		c, err := r.commit(h)
		if err != nil {
			return nil, err
		}
		nodes[h] = &node{
			c:       Commit{Hash: h, When: c.Committer.When, Merge: len(c.ParentHashes) > 1},
			parents: c.ParentHashes,
		}
		if len(nodes) > max {
			return nil, ErrTooManyCommits
		}
		stack = append(stack, c.ParentHashes...)
	}
	ready := &commitHeap{}
	for h, n := range nodes {
		for _, p := range n.parents {
			if pn, ok := nodes[p]; ok {
				n.pending++
				pn.children = append(pn.children, h)
			}
		}
	}
	for _, n := range nodes {
		if n.pending == 0 {
			heap.Push(ready, n.c)
		}
	}
	out := make([]Commit, 0, len(nodes))
	for ready.Len() > 0 {
		c := heap.Pop(ready).(Commit)
		out = append(out, c)
		for _, ch := range nodes[c.Hash].children {
			n := nodes[ch]
			n.pending--
			if n.pending == 0 {
				heap.Push(ready, n.c)
			}
		}
	}
	return out, nil
}

type commitHeap []Commit

func (h commitHeap) Len() int { return len(h) }
func (h commitHeap) Less(i, j int) bool {
	if !h[i].When.Equal(h[j].When) {
		return h[i].When.Before(h[j].When)
	}
	return h[i].Hash.String() < h[j].Hash.String()
}
func (h commitHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *commitHeap) Push(x any)   { *h = append(*h, x.(Commit)) }
func (h *commitHeap) Pop() any {
	old := *h
	c := old[len(old)-1]
	*h = old[:len(old)-1]
	return c
}

// errTooBig aborts encoding once a diff passes its byte cap.
var errTooBig = errors.New("diff too large")

type cappedBuffer struct {
	bytes.Buffer
	max int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if b.max > 0 && b.Len()+len(p) > b.max {
		return 0, errTooBig
	}
	return b.Buffer.Write(p)
}

// Diff returns c's unified diff against its first parent (a root commit
// against the empty tree), 3 context lines, binary files left out, and
// every path written as "<full sha>/<path>". When the diff would exceed
// maxBytes (maxBytes > 0), it returns skipped and no diff.
func (r *Repo) Diff(c Commit, maxBytes int) (diff []byte, skipped bool, err error) {
	return r.diff(c, maxBytes, true)
}

// PlainDiff is Diff with real paths and no size cap, for the model's
// context.
func (r *Repo) PlainDiff(c Commit) ([]byte, error) {
	d, _, err := r.diff(c, 0, false)
	return d, err
}

func (r *Repo) diff(c Commit, maxBytes int, prefix bool) ([]byte, bool, error) {
	obj, err := r.commit(c.Hash)
	if err != nil {
		return nil, false, err
	}
	tree, err := obj.Tree()
	if err != nil {
		return nil, false, err
	}
	var parentTree *object.Tree
	if len(obj.ParentHashes) > 0 {
		p, err := r.commit(obj.ParentHashes[0])
		if err != nil {
			return nil, false, err
		}
		if parentTree, err = p.Tree(); err != nil {
			return nil, false, err
		}
	}
	changes, err := object.DiffTree(parentTree, tree)
	if err != nil {
		return nil, false, err
	}
	patch, err := changes.Patch()
	if err != nil {
		return nil, false, err
	}
	pfx := ""
	if prefix {
		pfx = c.Hash.String() + "/"
	}
	buf := &cappedBuffer{max: maxBytes}
	if err := fdiff.NewUnifiedEncoder(buf, 3).Encode(textPatch{patch, pfx}); err != nil {
		if errors.Is(err, errTooBig) {
			return nil, true, nil
		}
		return nil, false, err
	}
	return buf.Bytes(), false, nil
}

// textPatch drops binary file patches and prefixes paths.
type textPatch struct {
	p      fdiff.Patch
	prefix string
}

func (t textPatch) Message() string { return "" }
func (t textPatch) FilePatches() []fdiff.FilePatch {
	var out []fdiff.FilePatch
	for _, fp := range t.p.FilePatches() {
		if fp.IsBinary() {
			continue
		}
		out = append(out, prefixedFilePatch{fp, t.prefix})
	}
	return out
}

type prefixedFilePatch struct {
	fdiff.FilePatch
	prefix string
}

func (p prefixedFilePatch) Files() (from, to fdiff.File) {
	f, t := p.FilePatch.Files()
	return wrapFile(f, p.prefix), wrapFile(t, p.prefix)
}

func wrapFile(f fdiff.File, prefix string) fdiff.File {
	if f == nil {
		return nil
	}
	return prefixedFile{f, prefix}
}

type prefixedFile struct {
	f      fdiff.File
	prefix string
}

func (p prefixedFile) Hash() plumbing.Hash     { return p.f.Hash() }
func (p prefixedFile) Mode() filemode.FileMode { return p.f.Mode() }
func (p prefixedFile) Path() string            { return p.prefix + p.f.Path() }

// SplitPath undoes Diff's path prefix.
func SplitPath(p string) (commit, path string, ok bool) {
	sha, rest, found := strings.Cut(p, "/")
	if !found || len(sha) != 40 || !isHex(sha) || rest == "" {
		return "", "", false
	}
	return sha, rest, true
}
