package toolregistry

import (
	"io/fs"
	"os"
	"path/filepath"
)

// RemoveReadOnly deletes a private tree that was locked to 0500. os.RemoveAll
// alone cannot unlink entries inside a read-only directory, so it leaks them.
func RemoveReadOnly(root string) error {
	// WalkDir does not follow symlinks, so this never chmods outside root.
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			_ = os.Chmod(path, 0700)
		}
		return nil
	})
	return os.RemoveAll(root)
}
