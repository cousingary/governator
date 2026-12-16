package toolregistry

import (
	"os"
	"testing"
)

// A private copy lives in a 0500 directory; Close must still remove it.
func TestSealedCopyCloseRemovesItsDirectory(t *testing.T) {
	self, err := os.Open(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	h := &Handle{file: self, Identity: Identity{CanonicalPath: "/usr/bin/tool"}}
	defer h.Close()

	t.Setenv("TMPDIR", t.TempDir())
	sc, err := h.SealedExecutablePath()
	if err != nil {
		t.Fatal(err)
	}
	if err := sc.Close(); err != nil {
		t.Fatal(err)
	}
	left, err := os.ReadDir(os.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Fatalf("Close left %d entries in TMPDIR", len(left))
	}
}
