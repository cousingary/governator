//go:build redteam

package redteam

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/cousingary/governator/internal/toolregistry"
)

func v7S4SecureDir(t *testing.T) string {
	t.Helper()
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(home, ".gov-v7-s4-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func v7S4Copy(t *testing.T, src, dst string) {
	t.Helper()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, b, 0o755); err != nil {
		t.Fatal(err)
	}
}

// v7S4HostileMarker is appended to the "hostile" binary; the helper below
// exits 1 when it finds it at the end of its own executable image.
var v7S4HostileMarker = []byte("\nGOV-V7-S4-HOSTILE\n")

// init doubles as the enrolled tool: when this test binary is re-executed with
// GOV_V7_S4_HELPER=1 it prints "sealed-object", or exits 1 if the image it was
// launched from carries v7S4HostileMarker. It is an init(), not a Test*, so the
// redteam inventory (redteamgate's exact-manifest accounting) never sees it.
// The test binary stands in for /bin/echo and /bin/false because on Ubuntu
// 26.04+ those are multi-call coreutils links that dispatch on argv[0] and
// cannot run as a copy launched via /proc/self/fd/N.
func init() {
	if os.Getenv("GOV_V7_S4_HELPER") != "1" {
		return
	}
	image, err := os.ReadFile("/proc/self/exe")
	if err != nil || bytes.HasSuffix(image, v7S4HostileMarker) {
		os.Exit(1)
	}
	os.Stdout.WriteString("sealed-object\n")
	os.Exit(0)
}

func v7S4ToolSwap(t *testing.T, name string) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("conditional: sealed fd launch requires Linux")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := v7S4SecureDir(t)
	bin, hostile := filepath.Join(dir, name), filepath.Join(dir, "hostile")
	v7S4Copy(t, self, bin)
	v7S4Copy(t, self, hostile)
	hf, err := os.OpenFile(hostile, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hf.Write(v7S4HostileMarker); err != nil {
		t.Fatal(err)
	}
	if err := hf.Close(); err != nil {
		t.Fatal(err)
	}
	regDir := v7S4SecureDir(t)
	regFile := filepath.Join(regDir, "tools.yaml")
	t.Setenv("GOV_TOOLREGISTRY_FILE", regFile)
	if _, err := toolregistry.Enroll(name, bin); err != nil {
		t.Fatal(err)
	}
	reg, err := toolregistry.Load()
	if err != nil {
		t.Fatal(err)
	}
	h, err := reg.ResolveHandle(name, "", toolregistry.KindTrustedController)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if err := os.Rename(hostile, bin); err != nil {
		t.Fatal(err)
	}
	cmd, err := h.Command(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	cmd.Env = append(os.Environ(), "GOV_V7_S4_HELPER=1")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("replacement executable ran: %v", err)
	}
	if strings.TrimSpace(string(out)) != "sealed-object" {
		t.Fatalf("replacement altered executed bytes: %q", out)
	}
}

func TestV7Case13BashReplacementCannotChangeExecutedBytes(t *testing.T)   { v7S4ToolSwap(t, "bash") }
func TestV7Case14GitReplacementCannotChangeExecutedBytes(t *testing.T)    { v7S4ToolSwap(t, "git") }
func TestV7Case15PythonReplacementCannotChangeExecutedBytes(t *testing.T) { v7S4ToolSwap(t, "python3") }

// TestV7Case16GovernatorSelfIdentityUsesRunningObject originally also
// asserted enforce.go's source literally contained `return "/proc/self/exe",
// nil` -- Sol v9 P0-1 found that literal to be the defect, not evidence
// against it: handing that path STRING through unshare re-resolves "self" as
// unshare, not Governator (see enforce.openSelfExecutable and the production
// integration test in internal/redteam/v9_s1_wrapper_composition_test.go,
// which exercises the fixed behavior end to end). A source-inspection
// assertion that a known-hostile line still exists is a regression lock, not
// a regression test, so it is removed here; this test keeps only the
// identity.go check, which was never the defective line.
func TestV7Case16GovernatorSelfIdentityUsesRunningObject(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	identity, err := os.ReadFile(filepath.Join(root, "internal", "runtime", "identity.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(identity), `hashFileContent("/proc/self/exe")`) {
		t.Fatal("self identity reopens a mutable executable pathname")
	}
}
