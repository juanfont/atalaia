package history

import (
	"context"
	"io"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
)

// EachHeadFile calls fn once with the content of each distinct blob in
// the tree of the bundle's HEAD, binary ones included: presence of a
// value depends only on content. Blobs over maxBytes are not read and
// are counted in skipped, so a caller can tell "not in HEAD" from "not
// searched". ok is false when the bundle has no HEAD.
func (r *Repo) EachHeadFile(ctx context.Context, maxBytes int64, fn func(content string) error) (ok bool, skipped int, err error) {
	if r.Header.Head.IsZero() {
		return false, 0, nil
	}
	head, found := peel(r.Storer, r.Header.Head)
	if !found {
		return false, 0, nil
	}
	c, err := r.commit(head)
	if err != nil {
		return false, 0, err
	}
	tree, err := c.Tree()
	if err != nil {
		return false, 0, err
	}
	walker := object.NewTreeWalker(tree, true, nil)
	defer walker.Close()
	done := map[plumbing.Hash]bool{}
	for {
		if err := ctx.Err(); err != nil {
			return true, skipped, err
		}
		_, entry, err := walker.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return true, skipped, err
		}
		if !entry.Mode.IsFile() || done[entry.Hash] {
			continue
		}
		done[entry.Hash] = true
		o, err := r.Storer.EncodedObject(plumbing.BlobObject, entry.Hash)
		if err != nil {
			return true, skipped, err
		}
		if o.Size() > maxBytes {
			skipped++
			continue
		}
		text, err := r.blob(entry.Hash)
		if err != nil {
			return true, skipped, err
		}
		if err := fn(text); err != nil {
			return true, skipped, err
		}
	}
	return true, skipped, nil
}
