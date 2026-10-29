package agents

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cousingary/governator/internal/contracts"
)

// TestSpecFromContract asserts the abstract spec is derived once from the mode
// lock + forbidden list, and that read-only modes tighten the sandbox while
// write-capable modes keep workspace-write + on-request approval.
func TestSpecFromContract(t *testing.T) {
	workdir := "/tmp/work"
	tests := []struct {
		mode          contracts.Mode
		forbidNetwork bool
		wantSandbox   SandboxMode
		wantApproval  ApprovalPolicy
	}{
		{contracts.ModeSurgeon, false, SandboxWorkspaceWrite, ApprovalOnRequest},
		{contracts.ModeBatchWorker, false, SandboxWorkspaceWrite, ApprovalOnRequest},
		{contracts.ModeRepair, false, SandboxWorkspaceWrite, ApprovalOnRequest},
		{contracts.ModeScout, false, SandboxReadOnly, ApprovalNever},
		{contracts.ModeVerifier, false, SandboxReadOnly, ApprovalNever},
		{contracts.ModeArchitect, false, SandboxReadOnly, ApprovalNever},
		{contracts.ModeSurgeon, true, SandboxWorkspaceWrite, ApprovalOnRequest},
	}
	for _, tc := range tests {
		c := contracts.Contract{Mode: tc.mode}
		if tc.forbidNetwork {
			c.Forbidden.Behaviors = []string{"network"}
		}
		spec := SpecFromContract(c, workdir)
		if spec.Sandbox != tc.wantSandbox {
			t.Errorf("%s: sandbox=%s want %s", tc.mode, spec.Sandbox, tc.wantSandbox)
		}
		if spec.Approval != tc.wantApproval {
			t.Errorf("%s: approval=%s want %s", tc.mode, spec.Approval, tc.wantApproval)
		}
		if spec.Workdir != workdir {
			t.Errorf("%s: workdir=%s want %s", tc.mode, spec.Workdir, workdir)
		}
		if tc.forbidNetwork && spec.Network {
			t.Errorf("%s: forbidden network but spec.Network=true", tc.mode)
		}
	}
}

// TestNewRegistersAllBackends verifies all five adapters resolve from the
// contract's agent name (Phase 5: "Add Codex + GLM adapters").
func TestNewRegistersAllBackends(t *testing.T) {
	for _, name := range []string{"claude", "claude-code", "codex", "glm", "opencode", "pi"} {
		a, err := New(name)
		if err != nil {
			t.Fatalf("New(%q): %v", name, err)
		}
		if a.Name() == "" {
			t.Fatalf("%q: empty adapter name", name)
		}
	}
	if _, err := New("unknown"); err == nil {
		t.Fatal("unknown agent should error")
	}
}

// TestClaudeProjectsSpec asserts the abstract spec translates into Claude's
// native flags, and read-only modes tighten permission-mode to plan.
func TestClaudeProjectsSpec(t *testing.T) {
	write := BackendSpec{Approval: ApprovalOnRequest, Sandbox: SandboxWorkspaceWrite, Workdir: "/w"}
	flags := Claude{}.project(write)
	if !contains(flags, "--permission-mode") || !contains(flags, "acceptEdits") {
		t.Fatalf("write spec should map to acceptEdits: %v", flags)
	}
	if !contains(flags, "--add-dir=/w") {
		t.Fatalf("workdir must be added as a single bound value: %v", flags)
	}
	read := BackendSpec{Approval: ApprovalNever, Sandbox: SandboxReadOnly, Workdir: "/w"}
	flags = Claude{}.project(read)
	if !contains(flags, "plan") {
		t.Fatalf("read-only spec should map to plan: %v", flags)
	}
}

// TestCodexProjectsSpec asserts the abstract spec projects into codex's native
// approval_policy + sandbox_mode flags (plan §7.3).
func TestCodexProjectsSpec(t *testing.T) {
	spec := BackendSpec{Approval: ApprovalOnRequest, Sandbox: SandboxWorkspaceWrite, Workdir: "/w"}
	flags, err := Codex{}.project(spec)
	if err != nil {
		t.Fatal(err)
	}
	wantPrefix := []string{"--ask-for-approval", "on-request", "-c", "sandbox_workspace_write.network_access=false", "exec", "--json", "--ephemeral"}
	if len(flags) < len(wantPrefix) || !slices.Equal(flags[:len(wantPrefix)], wantPrefix) {
		t.Fatalf("codex root flags must precede exec: got %v, want prefix %v", flags, wantPrefix)
	}
	joined := strings.Join(flags, " ")
	for _, want := range []string{"exec", "--json", "--ephemeral", "--ask-for-approval", "on-request", "--sandbox", "workspace-write", "-C", "/w"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("codex flags missing %q: %v", want, flags)
		}
	}
	read := BackendSpec{Approval: ApprovalNever, Sandbox: SandboxReadOnly, Workdir: "/w"}
	flags, err = Codex{}.project(read)
	if err != nil {
		t.Fatal(err)
	}
	joined = strings.Join(flags, " ")
	if !strings.Contains(joined, "read-only") || !strings.Contains(joined, "never") {
		t.Fatalf("read-only codex spec mis-projected: %v", flags)
	}
	bogus := BackendSpec{Sandbox: "bogus", Workdir: "/w"}
	codex := Codex{}
	if _, err := codex.project(bogus); err == nil {
		t.Fatal("invalid sandbox should error")
	}
}

// TestGLMProjectsSpec asserts the generic adapter projects the spec into its
// native flag surface, including the Claude-Code-compatible isolation flags
// (--no-session-persistence, --safe-mode) that keep GLM runs hermetic.
func TestGLMProjectsSpec(t *testing.T) {
	spec := BackendSpec{Sandbox: SandboxWorkspaceWrite, Workdir: "/w"}
	flags, err := GLM{}.project(spec)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(flags, " ")
	for _, want := range []string{"stream-json", "acceptEdits", "--add-dir", "/w", "--safe-mode", "--no-session-persistence"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("glm flags missing %q: %v", want, flags)
		}
	}
	bogusGLM := BackendSpec{Sandbox: "bogus", Workdir: "/w"}
	glm := GLM{}
	if _, err := glm.project(bogusGLM); err == nil {
		t.Fatal("invalid sandbox should error")
	}
}

func TestOpenCodeAndPiProjectReadOnly(t *testing.T) {
	spec := BackendSpec{Approval: ApprovalNever, Sandbox: SandboxReadOnly, Workdir: "/w"}
	openFlags, err := OpenCode{}.project(spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"run", "--standalone", "--format", "json"} {
		if !contains(openFlags, want) {
			t.Fatalf("opencode flags missing %q: %v", want, openFlags)
		}
	}
	// OpenCode 2 rejects these; isolation and cwd come from the scoped config and the executor.
	for _, banned := range []string{"--pure", "--dir"} {
		if contains(openFlags, banned) {
			t.Fatalf("opencode flags must not include %q (V1 only): %v", banned, openFlags)
		}
	}
	piFlags, err := Pi{}.project(spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"--print", "--mode", "json", "--no-session", "--no-extensions", "--no-skills", "--tools", "read,grep,find,ls"} {
		if !contains(piFlags, want) {
			t.Fatalf("pi flags missing %q: %v", want, piFlags)
		}
	}
}

// TestAdaptersRunFakeBackend drives every adapter end-to-end against a fake
// backend binary, asserting the projected flags AND the prompt actually reach
// the backend argv and the transcript is captured. This is the adapter
// equivalent of the runtime cage-leak test: it proves the spec → flags →
// subprocess path is wired for each backend (a per-adapter wiring slip —
// e.g. forgetting to forward req.Prompt — fails here, not in production).
func TestAdaptersRunFakeBackend(t *testing.T) {
	tests := []struct {
		name      string
		envVar    string
		agent     Agent
		sandbox   SandboxMode
		wantFlags []string
	}{
		{"claude", "GOV_CLAUDE_BIN", Claude{}, SandboxWorkspaceWrite, []string{"acceptEdits", "--add-dir"}},
		{"codex", "GOV_CODEX_BIN", Codex{}, SandboxWorkspaceWrite, []string{"workspace-write", "on-request"}},
		{"glm", "GOV_GLM_BIN", GLM{}, SandboxWorkspaceWrite, []string{"acceptEdits", "--add-dir", "--safe-mode", "--no-session-persistence"}},
		{"opencode", "GOV_OPENCODE_BIN", OpenCode{}, SandboxReadOnly, []string{"--standalone", "--format", `"plugins"`, `"-*"`, `"opencode.*"`, `"resource": "*"`, `"effect": "deny"`}},
		{"pi", "GOV_PI_BIN", Pi{}, SandboxReadOnly, []string{"--no-session", "--no-extensions", "--no-skills", "read,grep,find,ls"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fakeBin := filepath.Join(t.TempDir(), "fake-"+tc.name)
			script := `#!/bin/sh
printf '%s\n' "$@"
for a in "$@"; do last="$a"; done
printf 'LAST_ARG=%s\n' "$last"
if [ -f opencode.json ]; then cat opencode.json; fi
printf '{"type":"result","total_cost_usd":0.1}\n'
`
			if err := os.WriteFile(fakeBin, []byte(script), 0755); err != nil {
				t.Fatal(err)
			}
			t.Setenv(tc.envVar, fakeBin)
			transcript := filepath.Join(t.TempDir(), "out.jsonl")
			workdir := t.TempDir()
			approval := ApprovalOnRequest
			if tc.sandbox == SandboxReadOnly {
				approval = ApprovalNever
			}
			spec := BackendSpec{Approval: approval, Sandbox: tc.sandbox, Workdir: workdir}
			res, err := tc.agent.Run(context.Background(), Request{
				Prompt: "do the thing", Workdir: workdir, Transcript: transcript,
				Timeout: 5 * time.Second, Spec: spec,
			})
			if err != nil {
				t.Fatal(err)
			}
			if res.ExitCode != 0 {
				t.Fatalf("exit=%d", res.ExitCode)
			}
			data, err := os.ReadFile(transcript)
			if err != nil {
				t.Fatal(err)
			}
			body := string(data)
			if !strings.Contains(body, "LAST_ARG=do the thing") {
				t.Fatalf("prompt not passed as final positional: %s", body)
			}
			for _, want := range tc.wantFlags {
				if !strings.Contains(body, want) {
					t.Fatalf("spec not projected (missing %q): %s", want, body)
				}
			}
			if tc.name == "opencode" {
				if _, err := os.Stat(filepath.Join(workdir, "opencode.json")); !os.IsNotExist(err) {
					t.Fatalf("scoped config was not removed: %v", err)
				}
			}
		})
	}
}

// TestRunCLIRejectsEmptyPrompt pins the guard: an adapter that fails to forward
// req.Prompt must error immediately instead of launching a backend that blocks
// on stdin until the budget timeout burns.
func TestRunCLIRejectsEmptyPrompt(t *testing.T) {
	_, err := runCLI(context.Background(), runCLIRequest{
		bin: "/bin/true", workdir: t.TempDir(),
		transcript: filepath.Join(t.TempDir(), "t.jsonl"), timeout: time.Second,
	})
	if err == nil || !strings.Contains(err.Error(), "empty prompt") {
		t.Fatalf("want empty-prompt error, got %v", err)
	}
}

func contains(slice []string, want string) bool {
	for _, s := range slice {
		if s == want {
			return true
		}
	}
	return false
}

func TestOpenCodeScopedConfigMergesAndRestores(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "opencode.json")
	orig := `{"model":"x/y","plugins":["./mine"],"permission":{"edit":"allow"}}`
	if err := os.WriteFile(path, []byte(orig), 0644); err != nil {
		t.Fatal(err)
	}
	restore, err := withScopedConfig(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	data, _ := os.ReadFile(path)
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("scoped config not JSON: %v\n%s", err, data)
	}
	if got["model"] != "x/y" {
		t.Fatalf("unrelated project setting lost: %v", got)
	}
	plugins := fmt.Sprint(got["plugins"])
	if plugins != "[./mine -* opencode.*]" {
		t.Fatalf("plugin isolation must come after existing entries, got %s", plugins)
	}
	if _, ok := got["permission"]; ok {
		t.Fatalf("V1 permission key must be dropped in read-only mode: %v", got)
	}
	if rules, _ := got["permissions"].([]any); len(rules) < 2 || fmt.Sprint(rules[0]) != "map[action:* effect:deny resource:*]" {
		t.Fatalf("read-only rules must start with a deny-all: %v", got["permissions"])
	}
	restore()
	if back, _ := os.ReadFile(path); string(back) != orig {
		t.Fatalf("original config not restored: %s", back)
	}
}

func TestOpenCodeScopedConfigWriteRunKeepsPermissionsAndSkipsJSONC(t *testing.T) {
	dir := t.TempDir()
	restore, err := withScopedConfig(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "opencode.json"))
	if strings.Contains(string(data), `"permissions"`) || !strings.Contains(string(data), `"-*"`) {
		t.Fatalf("write run: want plugin isolation only, got %s", data)
	}
	restore()
	if _, err := os.Stat(filepath.Join(dir, "opencode.json")); !os.IsNotExist(err) {
		t.Fatalf("config not removed after write run: %v", err)
	}

	jsonc := "// comment\n{\"model\":\"x/y\"}\n"
	if err := os.WriteFile(filepath.Join(dir, "opencode.json"), []byte(jsonc), 0644); err != nil {
		t.Fatal(err)
	}
	restore, _ = withScopedConfig(dir, false)
	restore()
	if back, _ := os.ReadFile(filepath.Join(dir, "opencode.json")); string(back) != jsonc {
		t.Fatalf("unparseable config must be left untouched in a write run: %s", back)
	}
}
