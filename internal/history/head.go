package history

import (
	"io"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
)

// EachHeadFile calls fn with every text file in the tree of the
// bundle's HEAD, paths escaped as in Added. Files over maxBytes and
// binary files are left out. ok is false when the bundle has no HEAD.
func (r *Repo) EachHeadFile(maxBytes int64, fn func(path, content string) error) (ok bool, err error) {
	if r.Header.Head.IsZero() {
		return false, nil
	}
	head, found := peel(r.Storer, r.Header.Head)
	if !found {
		return false, nil
	}
	c, err := r.commit(head)
	if err != nil {
		return false, err
	}
	tree, err := c.Tree()
	if err != nil {
		return false, err
	}
	walker := object.NewTreeWalker(tree, true, nil)
	defer walker.Close()
	for {
		name, entry, err := walker.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return true, err
		}
		if !entry.Mode.IsFile() {
			continue
		}
		o, err := r.Storer.EncodedObject(plumbing.BlobObject, entry.Hash)
		if err != nil {
			return true, err
		}
		if o.Size() > maxBytes {
			continue
		}
		text, err := r.blob(entry.Hash)
		if err != nil {
			return true, err
		}
		if isBinary(text) {
			continue
		}
		if err := fn(escapePath(name), text); err != nil {
			return true, err
		}
	}
	return true, nil
}
