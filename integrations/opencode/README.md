# OpenCode integration

The adapter writes the equivalent of `opencode.read-only.json` into its disposable
worktree during read-only runs and restores any prior file afterward. This is
configuration-level enforcement, not a kernel sandbox; Governator's fingerprint
scan remains authoritative.

**OpenCode 2 (2026-10-29): use `plugin-v2/`, not `plugin/`.** V2 does not run V1
plugins at all; a V1 plugin only logs `failed to load plugin` and the gate is
silently absent. `plugin-v2/index.ts` is the same gate on V2's API
(`ctx.tool.hook("execute.before" | "execute.after")`, default export
`{ id: "governator.gate", setup }`). V2 tools are `shell`, `edit`, `write`,
`patch` (gated once per file in its `patchText`), `read`, `glob`, `grep`.
Config (`~/.config/opencode/opencode.jsonc`): V2 reads `plugins` (not `plugin`) and a
configured local path must be a **directory** (a single `.ts` file is skipped):

    "plugins": ["/mnt/e/downloads/governator/integrations/opencode/plugin-v2"]

Check after every OpenCode upgrade: `opencode plugin list` must show
`governator.gate`. Verified 2026-10-29 only against the V2 type definitions and a
fake-host test (allow, deny, protected path, unparseable patch, fail-closed); a
live end-to-end denial through a V2 session is still owed. V2 equivalents of
the settings below: `snapshots: false`, `update: "notify"`, `permission` ->
ordered `permissions` array (`bash` -> `shell`).

**Adapter on V2 (2026-10-29, `internal/agents/opencode.go`):** runs
`opencode run --standalone --format json` with the worktree as process cwd
(V2's `run` has no `--pure` or `--dir`). `--standalone` gives the run a private
server so it never shares the user's background service. Every run gets a scoped
`opencode.json` (merged over the project's own, restored afterwards) with
`plugins: ["-*", "opencode.*"]` (V2's `--pure`: all plugins off, built-ins kept;
`-*` alone also removes the built-in agents) and `snapshots: false`. Read-only
runs add an ordered `permissions` list: deny everything, then allow
`read`/`glob`/`grep` and a shell allowlist. Checked against real V2 through a
throwaway session: edit, webfetch, external paths, `rm`, `git push` -> deny;
`git status`, `ls`, `cat`, `rg` -> allow; the project's rules beat a global
`permission: allow`. One unexplained first-probe deny of `git status` did not
repeat (3 allows after it). A config that is JSONC rather than plain JSON cannot
be merged: read-only runs replace it for the duration, write runs leave it
alone and so run WITHOUT plugin isolation.

**STILL OPEN (needs one real model run):** the `opencode-json` transcript
parsers (`internal/runtime/runtime.go`, `internal/attest/attest.go`,
`sol3_transcript_conformance.go`) were written for V1's event shape and expect a
final `{"type":"result"}`. The only V2 `run --format json` event seen so far is
`{"type":"error","timestamp":..,"sessionID":..,"error":{"type","message",..}}`
(captured 2026-10-29 on a free-tier limit). The tool-call and completion events
of a successful V2 run have not been captured, so tool auditing and the
completion check are unverified on V2 until they are. Everything below is the V1
(1.18.7) record.

**Live status (2026-07-28): the gate WORKS on opencode 1.18.7 via
`tool.execute.before`. Keep `permission` at `"allow"`/`"allow"`.**

The plugin gates on `tool.execute.before`, which fires on every tool call
*regardless of the configured permission policy*. It calls `gov gate check` and
throws on a deny, which OpenCode surfaces as a failed tool call — the command
never executes. Because it does not depend on the permission system, the old
bypass trap does not apply and no interactive prompts are introduced.

Verified 2026-07-28 on 1.18.7, isolated config via `OPENCODE_CONFIG`, with
`permission.bash = "allow"`:

- allow path — `echo govgate-probe-ok` → gate consulted, `allow=true`, command ran.
- deny path — same command with `gov` off `PATH` (forces fail-closed) → tool
  status `error`, `Governator denied: governator gate unavailable`, command did
  not run.

Not directly proven: a *policy* deny (e.g. `git push origin main`) blocked
end-to-end through the model. Every gov-forbidden command is also refused by the
model from `AGENTS.md` prose before it ever emits a tool call, and forcing one
through would mean actually running a destructive command if the gate failed.
The deny branch is shared with the fail-closed path proven above, and
`gov gate check` returns `{"allow":false,"reason":"push main forbidden by
authority manifest"}` for that command standalone.

**Superseded history (do not re-litigate).** The prior finding — "the plugin
never loads at all on 1.18.3, regardless of permission policy" — is stale. On
1.18.7 the plugin module evaluates and its factory runs. The real defect was the
hook name: `permission.ask` **no longer exists in the 1.18.7 runtime** (it now
exposes `permission.asked` / `permission.replied` / `permission.respond`), so the
old hook was silently inert and OpenCode fell through to an interactive prompt.
`permission.ask` is retained in the plugin only for runtimes older than 1.18.7.

The scoped `opencode.read-only.json` permission config remains the primary
read-only mechanism for adapter runs.

Load the plugin using OpenCode's normal project plugin configuration. Governator
invokes OpenCode with `--pure`, so plugins are intentionally disabled for
hermetic contract runs; use the plugin for interactive OpenCode sessions.
