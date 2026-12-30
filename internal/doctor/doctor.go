// Package doctor implements `gov doctor`'s diagnostic checks. Its
// exec.Command/exec.CommandContext calls (git/bash/python3/docker --version
// and --help probes) are read-only capability checks run by an operator
// invoking doctor directly -- never part of a governed run's execution
// authority path, so they are out of Sol v9 P0-6's scope (sovereign Git/Bash
// execution) and remain pathname-based. Swept 2026-07-19 (rc3 Session 5);
// tracked for Session 8's exec.Command allowlist, not fixed here.
package doctor

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/cousingary/governator/internal/agents"
	"github.com/cousingary/governator/internal/config"
	"github.com/cousingary/governator/internal/contextgraph"
	"github.com/cousingary/governator/internal/minimalism"
	"github.com/cousingary/governator/internal/observability"
	"github.com/cousingary/governator/internal/protectedpaths"
	"github.com/cousingary/governator/internal/tokenoptimizer"
	"github.com/cousingary/governator/internal/toolregistry"
)

type Status string

const (
	StatusOK   Status = "ok"
	StatusWarn Status = "warn"
	StatusFail Status = "fail"
)

type Check struct {
	Name     string
	Status   Status
	Detail   string
	Required bool
}

func Run() []Check {
	checks := []Check{
		checkConfig(),
		checkGit(),
		checkPython(),
		checkBash(),
		checkDocker(),
		checkUnshare(),
		checkRTK(),
		checkContextGraph(),
		checkMinimalism(),
		checkGovernedRuns(),
		checkProtectedManifest(),
		checkLedgerDirectory(),
		checkLandlock(),
		checkDrvfs(),
		checkToolRegistry(),
		// Phase 5: backend CLI flag-drift probes. Each adapter depends on a
		// small set of native flags that the backend can rename under us; the
		// probe runs the backend with --help/version and asserts the flags
		// still appear. Non-required (WARN) — a box need not run all backends.
		checkBackendFlags("claude", "claude", []string{}, []string{"--output-format", "--add-dir", "--permission-mode"}),
		checkCodexFlags(),
		checkBackendFlags("glm", "glm", []string{}, []string{"--output-format", "--add-dir", "--permission-mode"}),
		checkBackendFlags("opencode", "opencode", []string{"run"}, []string{"--format", "--standalone"}),
		checkBackendFlags("pi", "pi", []string{}, []string{"--print", "--mode", "--tools", "--no-session", "--no-extensions", "--no-skills"}),
	}
	for _, row := range agents.CapabilityMatrix() {
		checks = append(checks, Check{
			Name: "capability:" + row.Name, Status: StatusOK, Required: false,
			Detail: fmt.Sprintf("sandbox=%t read-only=%t approval=%t network=%t transcript=%s",
				row.NativeSandbox, row.NativeReadOnly, row.NativeApprovalPolicy,
				row.NetworkControl, row.TranscriptFormat),
		})
	}
	return checks
}

func Passed(checks []Check) bool {
	for _, check := range checks {
		if check.Required && check.Status == StatusFail {
			return false
		}
	}
	return true
}

// checkGit is report S4's explicit exit criterion: "gov doctor fails
// loudly on an untrusted git." A bare exec.LookPath trusts whatever PATH
// currently resolves "git" to, with no verification and (worse) no memory
// across invocations — exactly the P0-5 gap report attack 10 exploits.
// Resolving through the trusted-tool registry instead verifies canonical
// path, content hash, owner, mode and non-writable parent directories
// every time, and — on the first successful resolution when no path is
// pinned yet — persists that exact file as the pin (toolregistry.Pin), so
// every later run (in this process or any future one) checks that same
// file rather than repeating an ambient PATH lookup a subsequently
// poisoned PATH could redirect.
func checkGit() Check {
	check := Check{Name: "git", Required: true}
	registry, err := toolregistry.Load()
	if err != nil {
		check.Status, check.Detail = StatusFail, err.Error()
		return check
	}
	identity, err := registry.Resolve("git", "git")
	if err != nil {
		check.Status, check.Detail = StatusFail, "untrusted: "+err.Error()
		return check
	}
	path := identity.CanonicalPath
	output, err := exec.Command(path, "--version").Output() // govratchet:exec-allow(diagnostic_only)
	if err != nil {
		check.Status, check.Detail = StatusFail, err.Error()
		return check
	}
	version, ok := parseVersion(string(output), "git version ")
	if !ok || versionLess(version, [3]int{2, 30, 0}) {
		check.Status, check.Detail = StatusFail, fmt.Sprintf("need git >=2.30; got %s", strings.TrimSpace(string(output)))
		return check
	}
	help, _ := exec.Command(path, "worktree", "-h").CombinedOutput() // govratchet:exec-allow(diagnostic_only)
	if !bytes.Contains(help, []byte("git worktree")) || !bytes.Contains(help, []byte("add")) {
		check.Status, check.Detail = StatusFail, "git worktree support was not detected"
		return check
	}
	check.Status, check.Detail = StatusOK, fmt.Sprintf("%d.%d.%d with worktree support", version[0], version[1], version[2])
	return check
}

// checkTrustedTool resolves+verifies name through the trusted-tool registry
// -- pinning it on first successful resolution, mirroring checkGit's
// trust-on-first-use pattern -- and records versionArgs' output as the
// check's detail. Shared by every controller tool added in Session 2
// (post-v4 hardening plan item C: unshare/bash/docker/python3 were
// previously resolved via a bare ambient PATH lookup at their call sites,
// same class of gap S4 closed for git) so each gets identical treatment
// without duplicating checkGit's resolve/pin/version boilerplate per tool.
func checkTrustedTool(name string, required bool, versionArgs ...string) Check {
	check := Check{Name: name, Required: required}
	registry, err := toolregistry.Load()
	if err != nil {
		check.Status, check.Detail = StatusFail, err.Error()
		return check
	}
	identity, err := registry.Resolve(name, name)
	if err != nil {
		status := StatusFail
		if !required {
			status = StatusWarn
		}
		check.Status, check.Detail = status, "untrusted: "+err.Error()
		return check
	}
	output, verr := exec.Command(identity.CanonicalPath, versionArgs...).CombinedOutput() // govratchet:exec-allow(diagnostic_only)
	if verr != nil {
		check.Status, check.Detail = StatusOK, fmt.Sprintf("trusted at %s but %s failed: %v", identity.CanonicalPath, strings.Join(versionArgs, " "), verr)
		return check
	}
	check.Status, check.Detail = StatusOK, strings.TrimSpace(string(output))
	return check
}

func checkPython() Check {
	return checkTrustedTool("python3", true, "--version")
}

// checkBash is required: every job contract's success.validators (schema.go
// mandates at least one) runs as a bash -lc command -- see runner.go/
// runtime.go's shell() helpers -- so an unresolvable/untrusted bash means no
// governed run can ever reach a success determination.
func checkBash() Check {
	return checkTrustedTool("bash", true, "--version")
}

// checkDocker is non-required: only contracts that declare `runner: docker`
// need it (CheckDockerAvailable already gates that path separately); a box
// that never uses the Docker runner need not have docker installed at all.
func checkDocker() Check {
	return checkTrustedTool("docker", false, "--version")
}

// checkUnshare is non-required: enforce.NewPlan/containment.NewScope already
// degrade gracefully when unshare is unavailable for anything but a
// high-risk local run (which fails closed at launch time, not at doctor
// time) -- mirrors checkLandlock's WARN-not-FAIL severity for the same
// reason.
func checkUnshare() Check {
	return checkTrustedTool("unshare", false, "--version")
}

func checkRTK() Check {
	status, err := tokenoptimizer.Resolve()
	check := Check{Name: "rtk token optimizer", Required: status.Mode == "required"}
	if err != nil {
		check.Status, check.Detail = StatusFail, err.Error()
		return check
	}
	if status.Mode == "off" {
		check.Status, check.Detail = StatusOK, "disabled by configuration"
		return check
	}
	if !status.Enabled {
		check.Status, check.Detail = StatusWarn, status.Bin+" not found in PATH; token optimization inactive"
		return check
	}
	output, versionErr := exec.Command(status.Path, "--version").CombinedOutput() // govratchet:exec-allow(diagnostic_only)
	if versionErr != nil {
		check.Status = StatusWarn
		if check.Required {
			check.Status = StatusFail
		}
		check.Detail = fmt.Sprintf("%s found but --version failed: %v", status.Path, versionErr)
		return check
	}
	check.Status, check.Detail = StatusOK, strings.TrimSpace(string(output))
	return check
}

func checkContextGraph() Check {
	status, err := contextgraph.Resolve()
	check := Check{Name: "context graph", Required: status.Mode == "required"}
	if err != nil {
		check.Status, check.Detail = StatusFail, err.Error()
		return check
	}
	if status.Mode == "off" {
		check.Status, check.Detail = StatusOK, "disabled by configuration"
		return check
	}
	if !status.Enabled {
		check.Status, check.Detail = StatusWarn, fmt.Sprintf("%s (%s) not found in PATH; structural context inactive", status.Provider, status.Bin)
		return check
	}
	version, err := contextgraph.Version(context.Background(), status)
	if err != nil {
		check.Status = StatusWarn
		if check.Required {
			check.Status = StatusFail
		}
		check.Detail = err.Error()
		return check
	}
	cwd, err := os.Getwd()
	if err != nil {
		check.Status, check.Detail = StatusWarn, fmt.Sprintf("%s; cannot inspect current directory: %v", version, err)
		return check
	}
	stats, err := contextgraph.Inspect(context.Background(), status, cwd)
	if err != nil || !stats.Initialized {
		check.Status, check.Detail = StatusOK, version+"; current directory not indexed"
		return check
	}
	check.Status = StatusOK
	check.Detail = fmt.Sprintf("%s; files=%d nodes=%d edges=%d db_bytes=%d index=%s", version, stats.FileCount, stats.NodeCount, stats.EdgeCount, stats.DBSizeBytes, stats.IndexPath)
	return check
}

func checkMinimalism() Check {
	status, err := minimalism.Resolve()
	check := Check{Name: "minimalism ruleset"}
	if err != nil {
		check.Status, check.Detail = StatusFail, err.Error()
		return check
	}
	if !status.Enabled {
		check.Status, check.Detail = StatusOK, "disabled by configuration"
		return check
	}
	check.Status = StatusOK
	check.Detail = fmt.Sprintf("mode=%s (ponytail-derived ruleset injected into prompts)", status.Mode)
	return check
}

// checkGovernedRuns guards against reading "doctor: OK" as proof that RTK and
// the context graph are actually saving tokens. Both are only exercised by
// `gov run`'s backend-invocation path (never the interactive PreToolUse hook),
// so a healthy doctor report is compatible with zero real runs ever having
// happened — as it was here until 2026-07-06. WARN, not FAIL: presence checks
// above already cover installation health: this is a distinct claim
// ("has it ever actually run") that a clean doctor pass does not establish.
func checkGovernedRuns() Check {
	check := Check{Name: "governed runs", Required: false}
	home, err := governorHome()
	if err != nil {
		check.Status, check.Detail = StatusWarn, err.Error()
		return check
	}
	report, err := observability.UsageSummaryFor(home, "")
	if err != nil {
		check.Status, check.Detail = StatusWarn, err.Error()
		return check
	}
	if report.Runs == 0 {
		check.Status, check.Detail = StatusWarn,
			"0 governed runs recorded; RTK/graph token-saving effect is unverified until `gov run` executes at least one real job"
		return check
	}
	check.Status = StatusOK
	check.Detail = fmt.Sprintf("%d run(s), %d with measured usage, %d total tokens", report.Runs, report.MeasuredRuns, report.TotalTokens)
	return check
}

func checkProtectedManifest() Check {
	check := Check{Name: "protected paths", Required: true}
	manifest := protectedpaths.Manifest()
	file, err := os.Open(manifest)
	if err != nil {
		check.Status, check.Detail = StatusFail, fmt.Sprintf("%s: %v", manifest, err)
		return check
	}
	defer file.Close()

	active := 0
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			active++
		}
	}
	if err := scanner.Err(); err != nil {
		check.Status, check.Detail = StatusFail, fmt.Sprintf("%s: %v", manifest, err)
		return check
	}
	check.Status, check.Detail = StatusOK, fmt.Sprintf("%s readable (%d active patterns)", manifest, active)
	return check
}

func checkLedgerDirectory() Check {
	check := Check{Name: "ledger directory", Required: true}
	home, err := governorHome()
	if err != nil {
		check.Status, check.Detail = StatusFail, err.Error()
		return check
	}
	if err := os.MkdirAll(home, 0o700); err != nil {
		check.Status, check.Detail = StatusFail, err.Error()
		return check
	}
	probe, err := os.CreateTemp(home, ".doctor-write-")
	if err != nil {
		check.Status, check.Detail = StatusFail, err.Error()
		return check
	}
	name := probe.Name()
	closeErr := probe.Close()
	removeErr := os.Remove(name)
	if closeErr != nil || removeErr != nil {
		check.Status, check.Detail = StatusFail, fmt.Sprintf("write probe cleanup failed: close=%v remove=%v", closeErr, removeErr)
		return check
	}
	check.Status, check.Detail = StatusOK, home+" writable"
	return check
}

func checkLandlock() Check {
	check := Check{Name: "landlock", Required: false}
	if runtime.GOOS != "linux" {
		check.Status, check.Detail = StatusWarn, "unavailable (non-Linux); optional"
		return check
	}
	data, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		check.Status, check.Detail = StatusWarn, "unavailable (kernel LSM list not exposed); optional"
		return check
	}
	if !strings.Contains(string(data), "landlock") {
		check.Status, check.Detail = StatusWarn, "unavailable (not listed by kernel); optional"
		return check
	}
	check.Status, check.Detail = StatusOK, "listed by kernel; adapter self-restriction may be enabled"
	return check
}

func checkDrvfs() Check {
	check := Check{Name: "filesystem", Required: false}
	cwd, err := os.Getwd()
	if err != nil {
		check.Status, check.Detail = StatusWarn, "cannot resolve current directory: "+err.Error()
		return check
	}
	data, err := os.ReadFile("/proc/mounts")
	if err != nil {
		check.Status, check.Detail = StatusWarn, "cannot inspect /proc/mounts: "+err.Error()
		return check
	}

	mountpoint, fsType, options := mountForPath(cwd, string(data))
	if mountpoint == "" {
		check.Status, check.Detail = StatusWarn, "mount not found for "+cwd
		return check
	}
	if fsType == "9p" && strings.Contains(options, "aname=drvfs") {
		check.Status, check.Detail = StatusOK, fmt.Sprintf("drvfs detected at %s; polling/diff watchers required", mountpoint)
		return check
	}
	check.Status, check.Detail = StatusOK, fmt.Sprintf("%s on %s", fsType, mountpoint)
	return check
}

// checkBackendFlags probes a coding-agent backend's --help output to assert the
// native flags the adapter depends on still exist (plan risk: "Backend CLI flag
// drift"). The env override lets tests point at a fake binary. Non-required:
// missing backend = WARN (the box need not run all three), but a present backend
// MISSING a depended-on flag = FAIL (the adapter would mis-govern silently).
func backendHelpArgs(helpArgs []string) []string {
	args := append([]string(nil), helpArgs...)
	return append(args, "--help")
}

func checkCodexFlags() Check {
	check := Check{Name: "backend:codex", Required: false}
	bin := config.BackendBin("codex")
	if bin == "" {
		bin = "codex"
	}
	path, err := exec.LookPath(bin)
	if err != nil {
		check.Status, check.Detail = StatusWarn, "codex not found in PATH (adapter unavailable)"
		return check
	}
	rootOutput, _ := exec.Command(path, "--help").CombinedOutput()         // govratchet:exec-allow(diagnostic_only)
	execOutput, _ := exec.Command(path, "exec", "--help").CombinedOutput() // govratchet:exec-allow(diagnostic_only)
	var missing []string
	if !bytes.Contains(rootOutput, []byte("--ask-for-approval")) {
		missing = append(missing, "root:--ask-for-approval")
	}
	for _, flag := range []string{"--sandbox", "-C", "--json", "--ephemeral"} {
		if !bytes.Contains(execOutput, []byte(flag)) {
			missing = append(missing, "exec:"+flag)
		}
	}
	if len(missing) > 0 {
		check.Status = StatusFail
		check.Detail = fmt.Sprintf("%s present but missing flag(s): %s (adapter must be updated)", bin, strings.Join(missing, ", "))
		return check
	}
	check.Status = StatusOK
	check.Detail = bin + " present with root approval and exec sandbox/transcript flags"
	return check
}

func checkBackendFlags(name, defaultBin string, helpArgs, requiredFlags []string) Check {
	check := Check{Name: "backend:" + name, Required: false}
	configName := name
	if name == "claude" {
		configName = "claude-code"
	}
	bin := config.BackendBin(configName)
	if bin == "" {
		bin = defaultBin
	}
	path, err := exec.LookPath(bin)
	if err != nil {
		check.Status, check.Detail = StatusWarn, name+" not found in PATH (adapter unavailable)"
		return check
	}
	args := backendHelpArgs(helpArgs)
	output, _ := exec.Command(path, args...).CombinedOutput() // govratchet:exec-allow(diagnostic_only)
	body := string(output)
	var missing []string
	for _, flag := range requiredFlags {
		if !strings.Contains(body, flag) {
			missing = append(missing, flag)
		}
	}
	if len(missing) > 0 {
		check.Status = StatusFail
		check.Detail = fmt.Sprintf("%s present but missing flag(s): %s (adapter must be updated)", bin, strings.Join(missing, ", "))
		return check
	}
	check.Status = StatusOK
	check.Detail = fmt.Sprintf("%s present with required flags (%s)", bin, strings.Join(requiredFlags, ", "))
	return check
}

func governorHome() (string, error) {
	cfg, err := config.Load()
	if err != nil {
		return "", err
	}
	return cfg.LedgerDir, nil
}

// checkToolRegistry surfaces every declared trusted-tool entry (shipped
// defaults plus any operator additions in ~/.governator/tools.yaml) and
// whether each currently resolves and verifies. checkGit above is the
// hard, required gate for git specifically; this is the broader audit
// surface report S4 asks for ("bind every tool identity into the run
// record") — WARN, not FAIL, since an operator may have declared a
// provider (e.g. a context-graph tool) that simply isn't installed on this
// box, which is not itself a health problem.
func checkToolRegistry() Check {
	check := Check{Name: "trusted tool registry", Required: false}
	registry, err := toolregistry.Load()
	if err != nil {
		check.Status, check.Detail = StatusFail, err.Error()
		return check
	}
	names := []string{"git", "unshare", "systemd-run", "bash", "docker", "python3"}
	if cfg, cerr := config.Load(); cerr == nil && cfg.Graph.Mode != "off" && cfg.Graph.Provider != "" {
		names = append(names, cfg.Graph.Provider)
	}
	var trusted, untrusted, stale []string
	// A package update changes an enrolled tool's hash, so check every
	// enrolled entry, not only the well-known names.
	enrolled := map[string]bool{}
	for _, e := range registry.Entries() {
		if strings.TrimSpace(e.Path) == "" {
			continue
		}
		enrolled[e.Name] = true
		if _, terr := registry.Resolve(e.Name, ""); terr != nil {
			stale = append(stale, e.Name)
		} else {
			trusted = append(trusted, e.Name)
		}
	}
	sort.Strings(trusted)
	sort.Strings(stale)
	for _, name := range names {
		if enrolled[name] {
			continue
		}
		if _, terr := registry.Resolve(name, name); terr != nil {
			untrusted = append(untrusted, name)
		} else {
			trusted = append(trusted, name)
		}
	}
	if len(untrusted) > 0 || len(stale) > 0 {
		check.Status = StatusWarn
		check.Detail = "trusted: " + strings.Join(trusted, ", ")
		if len(untrusted) > 0 {
			check.Detail += "; not currently trusted/resolvable: " + strings.Join(untrusted, ", ")
		}
		if len(stale) > 0 {
			check.Detail += "; enrolled but no longer verifying: " + strings.Join(stale, ", ") + " (see `gov tools status`; if the change is a genuine update, run `gov tools rotate <name> <path>`)"
		}
		return check
	}
	check.Status = StatusOK
	check.Detail = fmt.Sprintf("trusted: %s (%s)", strings.Join(trusted, ", "), toolregistry.FilePath())
	return check
}

func checkConfig() Check {
	check := Check{Name: "configuration", Required: true}
	_, err := config.Load()
	if err != nil {
		check.Status, check.Detail = StatusFail, err.Error()
		return check
	}
	check.Status, check.Detail = StatusOK, config.Path()
	return check
}

func parseVersion(value, prefix string) ([3]int, bool) {
	var out [3]int
	value = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(value), prefix))
	value = strings.TrimPrefix(value, "go")
	parts := strings.SplitN(value, ".", 4)
	if len(parts) < 2 {
		return out, false
	}
	for i := 0; i < len(out) && i < len(parts); i++ {
		digits := strings.TrimLeftFunc(parts[i], func(r rune) bool { return r < '0' || r > '9' })
		end := 0
		for end < len(digits) && digits[end] >= '0' && digits[end] <= '9' {
			end++
		}
		if end == 0 {
			return out, false
		}
		n, err := strconv.Atoi(digits[:end])
		if err != nil {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

func versionLess(left, right [3]int) bool {
	for i := range left {
		if left[i] != right[i] {
			return left[i] < right[i]
		}
	}
	return false
}

func mountForPath(target, mounts string) (string, string, string) {
	target = filepath.Clean(target)
	bestMount, bestType, bestOptions := "", "", ""
	for _, line := range strings.Split(mounts, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		mountpoint := unescapeMount(fields[1])
		if target != mountpoint && !strings.HasPrefix(target, strings.TrimRight(mountpoint, "/")+"/") {
			continue
		}
		if len(mountpoint) > len(bestMount) {
			bestMount, bestType, bestOptions = mountpoint, fields[2], fields[3]
		}
	}
	return bestMount, bestType, bestOptions
}

func unescapeMount(value string) string {
	replacer := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	return replacer.Replace(value)
}
