package history

import (
	"bytes"
	"container/heap"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	fdiff "github.com/go-git/go-git/v5/plumbing/format/diff"
	"github.com/go-git/go-git/v5/plumbing/object"
)

// ErrTooManyCommits: the bundle holds more commits than allowed.
var ErrTooManyCommits = errors.New("bundle has more commits than server.sweeps.max_commits allows")

// ErrUndiffable: go-git could not diff the commit (some malformed or
// unusual trees, such as directory names with newlines, defeat it).
// Callers report the commit as unscanned rather than failing.
var ErrUndiffable = errors.New("commit cannot be diffed")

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

// blobFactor bounds the blob bytes a commit may need read and diffed:
// a commit whose changed blobs total more than blobFactor times the
// diff cap is skipped before anything is diffed. Diffing first and
// capping the output would read and diff arbitrarily large blobs.
const blobFactor = 4

// Diff returns c's unified diff against its first parent (a root commit
// against the empty tree), 3 context lines, binary files and paths with
// control characters left out, and every path written as
// "<full sha>/<path>". It returns skipped and no diff when the diff, or
// the blobs it needs, pass maxBytes (blobs: blobFactor times maxBytes).
func (r *Repo) Diff(c Commit, maxBytes int) (diff []byte, skipped bool, err error) {
	return r.encode(c, maxBytes, c.Hash.String()+"/")
}

// PlainDiff is Diff with real paths, for the model's context.
func (r *Repo) PlainDiff(c Commit, maxBytes int) (diff []byte, skipped bool, err error) {
	return r.encode(c, maxBytes, "")
}

func (r *Repo) encode(c Commit, maxBytes int, prefix string) ([]byte, bool, error) {
	patch, skipped, err := r.patch(c, maxBytes)
	if err != nil || skipped {
		return nil, skipped, err
	}
	buf := &cappedBuffer{max: maxBytes}
	if err := fdiff.NewUnifiedEncoder(buf, 3).Encode(textPatch{patch, prefix}); err != nil {
		if errors.Is(err, errTooBig) {
			return nil, true, nil
		}
		return nil, false, err
	}
	return buf.Bytes(), false, nil
}

// Block is a run of added lines; StartLine is the new-file line of the
// first.
type Block struct {
	StartLine int
	Content   string
}

// FileAdds is every added block of one file in one commit.
type FileAdds struct {
	Path   string
	Blocks []Block
}

// Added returns c's added lines per file, read from go-git's structured
// diff rather than from diff text, so no file content or file name can
// pose as a header. Same filtering and size rules as Diff.
func (r *Repo) Added(c Commit, maxBytes int) ([]FileAdds, bool, error) {
	patch, skipped, err := r.patch(c, maxBytes)
	if err != nil || skipped {
		return nil, skipped, err
	}
	var out []FileAdds
	for _, fp := range patch.FilePatches() {
		if fp.IsBinary() {
			continue
		}
		_, to := fp.Files()
		if to == nil {
			continue
		}
		fa := FileAdds{Path: to.Path()}
		line := 1
		for _, ch := range fp.Chunks() {
			content := ch.Content()
			n := strings.Count(content, "\n")
			if content != "" && !strings.HasSuffix(content, "\n") {
				n++
			}
			switch ch.Type() {
			case fdiff.Equal:
				line += n
			case fdiff.Add:
				fa.Blocks = append(fa.Blocks, Block{StartLine: line, Content: strings.TrimSuffix(content, "\n")})
				line += n
			}
		}
		if len(fa.Blocks) > 0 {
			out = append(out, fa)
		}
	}
	return out, false, nil
}

// patch builds c's patch against its first parent after dropping
// changes to paths with control characters and checking the size of
// every blob it would have to read.
func (r *Repo) patch(c Commit, maxBytes int) (fdiff.Patch, bool, error) {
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
		return nil, false, fmt.Errorf("%w: %v", ErrUndiffable, err)
	}
	kept := changes[:0]
	var blobBytes int64
	for _, ch := range changes {
		if hasControl(ch.From.Name) || hasControl(ch.To.Name) {
			continue
		}
		for _, e := range []object.ChangeEntry{ch.From, ch.To} {
			if e.Name == "" || !e.TreeEntry.Mode.IsFile() {
				continue
			}
			o, err := r.Storer.EncodedObject(plumbing.BlobObject, e.TreeEntry.Hash)
			if err != nil {
				return nil, false, err
			}
			blobBytes += o.Size()
		}
		kept = append(kept, ch)
	}
	if maxBytes > 0 && blobBytes > int64(blobFactor)*int64(maxBytes) {
		return nil, true, nil
	}
	patch, err := kept.Patch()
	if err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrUndiffable, err)
	}
	return patch, false, nil
}

func hasControl(s string) bool {
	for _, c := range s {
		if c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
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
