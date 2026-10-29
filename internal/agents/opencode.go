package agents

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/cousingary/governator/internal/config"
)

// OpenCode has no read-only CLI flag. For read-only contracts this adapter
// installs a worktree-scoped permission projection for the duration of the
// process. Runtime fingerprints remain authoritative.
type OpenCode struct{}

func (OpenCode) Name() string { return "opencode" }

func (OpenCode) Capabilities() Capability {
	return Capability{
		NativeApprovalPolicy: true,
		TranscriptFormat:     TranscriptOpenCode,
	}
}

func (OpenCode) project(spec BackendSpec) ([]string, error) {
	if spec.Workdir == "" {
		return nil, fmt.Errorf("opencode: spec.Workdir is required")
	}
	// OpenCode 2 has no --pure or --dir: the worktree is the process cwd (set
	// by the executor) and plugin isolation lives in the scoped config below.
	// --standalone gives the run a private server, so it never shares the
	// user's background service, its plugins, or its sessions.
	return []string{"run", "--standalone", "--format", "json"}, nil
}

type openCodeRule struct {
	Action   string `json:"action"`
	Resource string `json:"resource"`
	Effect   string `json:"effect"`
}

// openCodeReadOnlyRules is the V2 ordered rule list (last match wins). Anything
// not allowed below is denied, so a headless run never blocks on an "ask".
func openCodeReadOnlyRules() []openCodeRule {
	rules := []openCodeRule{{"*", "*", "deny"}}
	for _, action := range []string{"read", "glob", "grep"} {
		rules = append(rules, openCodeRule{action, "*", "allow"})
	}
	for _, cmd := range []string{
		"git status", "git diff", "git log", "git show", "git grep",
		"rg", "grep", "find", "ls", "cat", "head", "tail", "pwd",
	} {
		// A trailing " *" also matches the bare command.
		rules = append(rules, openCodeRule{"shell", cmd + " *", "allow"})
	}
	return rules
}

// openCodeScopedConfig overlays Governator's settings on whatever the project
// already configures. "-*" then "opencode.*" is V2's --pure: it disables every
// plugin except the built-ins (which supply agents, providers and tools).
func openCodeScopedConfig(base map[string]any, readOnly bool) map[string]any {
	plugins, _ := base["plugins"].([]any)
	base["plugins"] = append(plugins, "-*", "opencode.*")
	base["snapshots"] = false
	if readOnly {
		delete(base, "permission") // V1 spelling; the V2 list below must win
		base["permissions"] = openCodeReadOnlyRules()
	}
	return base
}

// withScopedConfig writes the scoped opencode.json for the run and returns a
// restore func. A pre-existing config that is not plain JSON (e.g. JSONC) cannot
// be merged: a read-only run replaces it for the duration (the permission
// projection is a safety control), a write run leaves it alone and loses plugin
// isolation.
func withScopedConfig(workdir string, readOnly bool) (func(), error) {
	path := filepath.Join(workdir, "opencode.json")
	previous, readErr := os.ReadFile(path)
	var previousMode os.FileMode
	base := map[string]any{}
	if readErr == nil {
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		previousMode = info.Mode().Perm()
		if json.Unmarshal(previous, &base) != nil {
			if !readOnly {
				return func() {}, nil
			}
			base = map[string]any{}
		}
	} else if !os.IsNotExist(readErr) {
		return nil, readErr
	}
	data, err := json.MarshalIndent(openCodeScopedConfig(base, readOnly), "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, append(data, '\n'), 0600); err != nil {
		return nil, err
	}
	return func() {
		if readErr == nil {
			_ = os.WriteFile(path, previous, previousMode)
		} else {
			_ = os.Remove(path)
		}
	}, nil
}

func (OpenCode) Run(parent context.Context, req Request) (Result, error) {
	bin := config.BackendBin("opencode")
	flags, err := OpenCode{}.project(req.Spec)
	if err != nil {
		return Result{}, err
	}
	restore, err := withScopedConfig(req.Workdir, req.Spec.Sandbox == SandboxReadOnly)
	if err != nil {
		return Result{}, err
	}
	defer restore()
	return runCLI(parent, runCLIRequest{
		bin: bin, resolvedBin: req.ResolvedBin, workdir: req.Workdir, transcript: req.Transcript,
		timeout: req.Timeout, prompt: req.Prompt, extraFlags: flags,
		executor: req.Executor,
	})
}
