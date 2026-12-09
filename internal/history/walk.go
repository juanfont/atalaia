package history

import (
	"bytes"
	"container/heap"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-git/go-git/v5/plumbing"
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

// blobFactor bounds the blob bytes a commit may need read: a commit
// whose changed files total more than blobFactor times the diff cap is
// skipped before any blob is read.
const blobFactor = 4

// contextLines of unchanged new-file text surround each added run.
const contextLines = 3

// Block is a run of added lines; StartLine is the new-file line of the
// first.
type Block struct {
	StartLine int
	Content   string
}

// FileAdds is every added block of one file in one commit. Path has
// control characters escaped as \xNN.
type FileAdds struct {
	Path   string
	Blocks []Block
	// lines is the whole new file, for context in Diff.
	lines []string
	// isNew is true when the file did not exist in the parent.
	isNew bool
}

// Added returns c's added lines per file against its first parent (a
// root commit against the empty tree). A line is added when the new
// file holds more copies of it than the old file: linear time whatever
// the files look like, unlike a minimal diff, and enough to find what a
// commit introduced. Binary files are left out. It returns skipped when
// the changed blobs pass blobFactor times maxBytes, or the encoded diff
// would pass maxBytes (maxBytes <= 0: no cap).
func (r *Repo) Added(c Commit, maxBytes int) ([]FileAdds, bool, error) {
	files, skipped, err := r.added(c, maxBytes)
	if err != nil || skipped {
		return nil, skipped, err
	}
	if maxBytes > 0 && encodedSize(files, "") > maxBytes {
		return nil, true, nil
	}
	return files, false, nil
}

// Diff renders Added as unified diff text with every path written as
// "<full sha>/<path>", for the detectors. Hunks carry only added lines
// and new-file context; removed lines are not shown.
func (r *Repo) Diff(c Commit, maxBytes int) (diff []byte, skipped bool, err error) {
	return r.render(c, maxBytes, c.Hash.String()+"/")
}

// PlainDiff is Diff with real paths, for the model's context.
func (r *Repo) PlainDiff(c Commit, maxBytes int) (diff []byte, skipped bool, err error) {
	return r.render(c, maxBytes, "")
}

func (r *Repo) render(c Commit, maxBytes int, prefix string) ([]byte, bool, error) {
	files, skipped, err := r.added(c, maxBytes)
	if err != nil || skipped {
		return nil, skipped, err
	}
	if maxBytes > 0 && encodedSize(files, prefix) > maxBytes {
		return nil, true, nil
	}
	var b bytes.Buffer
	for _, f := range files {
		writeFile(&b, f, prefix)
	}
	return b.Bytes(), false, nil
}

func (r *Repo) added(c Commit, maxBytes int) ([]FileAdds, bool, error) {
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
	type pair struct {
		path     string
		from, to plumbing.Hash
	}
	var pairs []pair
	var total int64
	for _, ch := range changes {
		if ch.To.Name == "" || !ch.To.TreeEntry.Mode.IsFile() {
			continue
		}
		p := pair{path: ch.To.Name, to: ch.To.TreeEntry.Hash}
		if ch.From.Name != "" && ch.From.TreeEntry.Mode.IsFile() {
			p.from = ch.From.TreeEntry.Hash
		}
		for _, h := range []plumbing.Hash{p.from, p.to} {
			if h.IsZero() {
				continue
			}
			o, err := r.Storer.EncodedObject(plumbing.BlobObject, h)
			if err != nil {
				return nil, false, err
			}
			total += o.Size()
		}
		pairs = append(pairs, p)
	}
	if maxBytes > 0 && total > int64(blobFactor)*int64(maxBytes) {
		return nil, true, nil
	}
	var out []FileAdds
	for _, p := range pairs {
		newText, err := r.blob(p.to)
		if err != nil {
			return nil, false, err
		}
		if isBinary(newText) {
			continue
		}
		var oldText string
		if !p.from.IsZero() {
			if oldText, err = r.blob(p.from); err != nil {
				return nil, false, err
			}
			if isBinary(oldText) {
				oldText = ""
			}
		}
		fa := addedLines(oldText, newText)
		if len(fa.Blocks) == 0 {
			continue
		}
		fa.Path = escapePath(p.path)
		fa.isNew = p.from.IsZero()
		out = append(out, fa)
	}
	return out, false, nil
}

func (r *Repo) blob(h plumbing.Hash) (string, error) {
	b, err := object.GetBlob(r.Storer, h)
	if err != nil {
		return "", err
	}
	rd, err := b.Reader()
	if err != nil {
		return "", err
	}
	defer rd.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(rd); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// isBinary uses git's rule: a NUL in the first 8000 bytes.
func isBinary(s string) bool {
	if len(s) > 8000 {
		s = s[:8000]
	}
	return strings.IndexByte(s, 0) >= 0
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}

// addedLines marks a new-file line added when the old file has no
// unmatched copy of it left.
func addedLines(oldText, newText string) FileAdds {
	have := map[string]int{}
	for _, l := range splitLines(oldText) {
		have[l]++
	}
	lines := splitLines(newText)
	fa := FileAdds{lines: lines}
	var run []string
	start := 0
	flush := func() {
		if len(run) > 0 {
			fa.Blocks = append(fa.Blocks, Block{StartLine: start, Content: strings.Join(run, "\n")})
			run = nil
		}
	}
	for i, l := range lines {
		if have[l] > 0 {
			have[l]--
			flush()
			continue
		}
		if len(run) == 0 {
			start = i + 1
		}
		run = append(run, l)
	}
	flush()
	return fa
}

// escapePath writes control characters and backslashes as \xNN, so
// a file name can never break a diff line or forge a header, and two
// different names never escape to the same text.
func escapePath(p string) string {
	if !needsEscape(p) {
		return p
	}
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c < 0x20 || c == 0x7f || c == '\\' {
			fmt.Fprintf(&b, "\\x%02x", c)
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func needsEscape(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f || s[i] == '\\' {
			return true
		}
	}
	return false
}

// hunk is a range of new-file lines, 1-based inclusive.
type hunk struct{ from, to int }

func hunks(f FileAdds) []hunk {
	var hs []hunk
	for _, bl := range f.Blocks {
		n := strings.Count(bl.Content, "\n") + 1
		h := hunk{max(1, bl.StartLine-contextLines), min(len(f.lines), bl.StartLine+n-1+contextLines)}
		if len(hs) > 0 && h.from <= hs[len(hs)-1].to+1 {
			hs[len(hs)-1].to = h.to
			continue
		}
		hs = append(hs, h)
	}
	return hs
}

func writeFile(b *bytes.Buffer, f FileAdds, prefix string) {
	path := prefix + f.Path
	fmt.Fprintf(b, "diff --git a/%s b/%s\n", path, path)
	if f.isNew {
		b.WriteString("--- /dev/null\n")
	} else {
		fmt.Fprintf(b, "--- a/%s\n", path)
	}
	fmt.Fprintf(b, "+++ b/%s\n", path)
	added := map[int]bool{}
	for _, bl := range f.Blocks {
		n := strings.Count(bl.Content, "\n") + 1
		for i := 0; i < n; i++ {
			added[bl.StartLine+i] = true
		}
	}
	for _, h := range hunks(f) {
		ctx := 0
		for ln := h.from; ln <= h.to; ln++ {
			if !added[ln] {
				ctx++
			}
		}
		fmt.Fprintf(b, "@@ -%d,%d +%d,%d @@\n", h.from, ctx, h.from, h.to-h.from+1)
		for ln := h.from; ln <= h.to; ln++ {
			if added[ln] {
				b.WriteByte('+')
			} else {
				b.WriteByte(' ')
			}
			b.WriteString(f.lines[ln-1])
			b.WriteByte('\n')
		}
	}
}

// encodedSize is len(rendered diff) without building it.
func encodedSize(files []FileAdds, prefix string) int {
	n := 0
	for _, f := range files {
		p := len(prefix) + len(f.Path)
		n += 2*p + 20 + p + 6 + p + 6
		for _, h := range hunks(f) {
			n += 40
			for ln := h.from; ln <= h.to; ln++ {
				n += len(f.lines[ln-1]) + 2
			}
		}
	}
	return n
}

// SplitPath undoes Diff's path prefix.
func SplitPath(p string) (commit, path string, ok bool) {
	sha, rest, found := strings.Cut(p, "/")
	if !found || len(sha) != 40 || !isHex(sha) || rest == "" {
		return "", "", false
	}
	return sha, rest, true
}
