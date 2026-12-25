// Package sink defines where capture stores objects: a Sink writes each key
// at most once, whole or not at all, so an object that exists is complete and
// never changes. Package sinktest holds the suite every Sink must pass.
package sink

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
)

var (
	// ErrExists marks a Create of a key that already holds an object.
	ErrExists = errors.New("the object already exists")
	// ErrNotExist marks an Open of a key that holds no object.
	ErrNotExist = errors.New("the object does not exist")
	// ErrInvalidKey marks a key CheckKey refuses.
	ErrInvalidKey = errors.New("invalid object key")
)

// Receipt describes the bytes one Create stored.
type Receipt struct {
	// SHA256 is their digest, in lowercase hex.
	SHA256 string
	// Size is their count.
	Size int64
}

// Sink stores objects create-once. It is safe for concurrent use.
type Sink interface {
	// Create stores everything body yields under key. When body fails, ctx
	// ends or the write fails, it stores nothing. When key already holds an
	// object, that object stays as it is and the error is ErrExists.
	Create(ctx context.Context, key string, body io.Reader) (Receipt, error)
	// Open returns the bytes stored under key, or ErrNotExist.
	Open(ctx context.Context, key string) (io.ReadCloser, error)
}

// maxKeyLen is the shortest limit of the three clouds (design doc, Storage
// layout).
const maxKeyLen = 1024

// keyPattern allows no empty, "." or ".." segment and no hidden file.
var keyPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)*$`)

// CheckKey refuses a key some Sink could not hold, or could read as a path
// outside its own. Every Sink calls it first.
func CheckKey(key string) error {
	if len(key) > maxKeyLen || !keyPattern.MatchString(key) {
		return fmt.Errorf("%w: it must match %s in at most %d bytes (got %.128q)", ErrInvalidKey, keyPattern, maxKeyLen, key)
	}
	return nil
}
