//go:build redteam

package redteam

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/cousingary/governator/internal/toolregistry"
)

// TestMain points this package at a private copy of the host's trusted-tool
// registry. Many tests enroll fake or temporary tools; without the copy those
// entries replace the operator's real ones and outlive the test.
func TestMain(m *testing.M) {
	os.Exit(runIsolated(m))
}

func runIsolated(m *testing.M) int {
	dir, err := os.MkdirTemp("", "gov-redteam-registry-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "isolate tool registry:", err)
		return 1
	}
	defer os.RemoveAll(dir)
	private := filepath.Join(dir, "tools.yaml")
	// A host with no registry yet stays that way: tests see a missing file.
	raw, err := os.ReadFile(toolregistry.FilePath())
	if err == nil {
		err = os.WriteFile(private, raw, 0600)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintln(os.Stderr, "isolate tool registry:", err)
		return 1
	}
	os.Setenv("GOV_TOOLREGISTRY_FILE", private)
	return m.Run()
}
