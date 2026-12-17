package runtime

import (
	"os"
	"testing"
)

// TestMain keeps the host's protected-path list and snapshot roots out of this
// package's tests. A test that needs a manifest sets GOV_PROTECTED_PATHS, which
// takes precedence.
func TestMain(m *testing.M) {
	os.Unsetenv("GOV_PROTECTED_PATHS")
	os.Setenv("GOV_PROTECTED_MANIFEST", os.DevNull)
	os.Setenv("GOV_SNAPSHOT_ROOTS_FILE", os.DevNull)
	os.Exit(m.Run())
}
