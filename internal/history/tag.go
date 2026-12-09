package history

import (
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
)

func decodeTag(o plumbing.EncodedObject) (plumbing.Hash, error) {
	var t object.Tag
	if err := t.Decode(o); err != nil {
		return plumbing.ZeroHash, err
	}
	return t.Target, nil
}
