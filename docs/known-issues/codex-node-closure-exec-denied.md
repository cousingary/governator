# `agent: codex` cannot launch under `containment.local_effectful_tiering: enforce` — frozen Node closure exec denied

**Status:** CLOSED — fixed in commit `17a3afa` (PR #9, merged to `main` 2026-10-10). Verified 2026-12-15 by reading
the code (`lockdownFrozenTree` in `internal/agents/handle.go` now keeps `entry` at 0500) and the regression
assertions in `internal/agents/handle_test.go` (frozen entry and native tool must stay 0500); the unit tier passes.
Not re-run live against Codex (that would start a real Codex session).

**Actual root cause (differs from the hypothesis below):** not Landlock. `lockdownFrozenTree`'s final pass chmod'ed
every file under the closure root, `entry` included, to 0400, stripping the execute bit, so the kernel's own DAC check
refused the exec before Landlock was consulted. The second item in the next-steps list is also fixed: `runtime.go`
now wraps the backend's launch error into the "did not confirm descendant extinction" message instead of hiding it.
The Landlock hypothesis in the body below is kept as the investigation record only.

*Original status line:* open, reported by an ironclad-forge session, not yet fixed. Reproduced 3/3, live, on this host (2026-08-06).

## Summary

Any `gov run` with `agent: codex`, under a `surgeon`/effectful contract with
`local_effectful_tiering: enforce` (the current default — see
`ironclad-forge/HANDOFF.md` §10), fails **before the agent does anything**.
`gov run`'s own top-level message is misleading:

```
run: descendant containment: backend stage did not confirm descendant extinction
```

That reads like a process-cleanup/kill-confirmation failure. It is not. The
actual error, visible only in the run's transcript file
(`~/.governator/transcripts/<run_id>.jsonl` — not surfaced anywhere in `gov
run`'s stdout or in `gov failures`), is:

```
Failed to find executable /tmp/governator-node-closure-<hash>/entry: Permission denied
```

Codex never starts. `internal/runtime/runtime.go`'s `ar.DescendantsGone`
check (line ~3645) is apparently `false` for *any* failed launch, not only a
genuine "process didn't die" case, so a total launch failure and a stuck
descendant currently produce the same generic top-level message — worth
fixing on its own, independent of the underlying cause below.

## Why this looked like something else at first

Two live attempts happened while unrelated `codex` processes were running
elsewhere on the host (an interactive `codex --yolo` session, an unrelated
pipeline calling `codex exec`), so "concurrent process collision" looked
like a plausible cause. A third attempt on a host with **zero** other codex
processes running (confirmed via `pgrep -af codex` immediately before)
failed **identically** — ruling that out. Only reading the transcript files
directly (not just `gov run`'s JSON result) surfaced the real error text.
**Lesson for next time this class of bug shows up:** check
`~/.governator/transcripts/<run_id>.jsonl` before trusting `gov run`'s own
summary message.

## Root-cause hypothesis (grounded in code, not confirmed by a fix)

1. `internal/agents/resolution.go`'s `isNodeExecutable()` gates a backend
   into the "frozen Node closure" launch path
   (`internal/agents/handle.go:buildFrozenNodeClosure`, `closureRoot`,
   `launchPath`). Confirmed live: `codex` on PATH
   (`/home/lam/.nvm/versions/node/v22.23.1/bin/codex`) is a symlink to
   `bin/codex.js`, `#!/usr/bin/env node` — a real Node shebang script, so
   this gate fires. `opencode` on PATH (`/home/lam/bin/opencode`) is a
   `#!/usr/bin/env bash` wrapper, not a Node script, so it never enters this
   path — **this is almost certainly why opencode-backed runs don't hit
   this bug and codex-backed ones do.**
2. `buildFrozenNodeClosure` (`handle.go:365`) copies the verified entry
   script to `os.MkdirTemp("", "governator-node-closure-*")` — an
   OS-default temp dir (`/tmp/...` here), **not** anywhere under the run's
   `Workspace`, with mode `0500` (owner r-x, so the POSIX bits themselves
   permit exec).
3. Under `containment.local_effectful_tiering: enforce` the backend launch
   is wrapped in Landlock (`internal/enforce`, `enforcePlan.Active`,
   `RunSandboxExec` / `__sandbox_exec`, per `enforce.go`'s own comments on
   `ROBinds`/`ConsumedDst` being pre-declared, workspace-relative
   placeholder paths that get bind-mounted before the Landlock ruleset is
   built). The ad-hoc `/tmp/governator-node-closure-<hash>` directory is
   created fresh, per-launch, **outside** `Workspace` and outside any
   `ROBind`/`ConsumedDst` — nothing in what was read here shows it ever
   being added to the Landlock ruleset's allowed-execute roots. Landlock is
   default-deny, so exec of a path never declared to it fails with EACCES —
   which surfaces to the caller as exactly the observed "Permission
   denied."
4. This would be the **same class of bug** `ironclad-forge/HANDOFF.md` §10
   finding #1 already documented for drvfs ("a file declared explicitly as
   a `read_root` still returns EACCES inside Landlock") — except here the
   frozen closure directory is dynamically generated per run and, from what
   was read, never gets declared to the ruleset at all, for any backend
   that takes this path.

**Not confirmed**: whether the Landlock ruleset-building code really omits
`closureRoot`, or grants it and something else is denying the exec. That
needs either a Landlock ruleset dump at the moment of the failing exec, or
tracing where `ROBinds`/read-roots actually get assembled for a
Node-closure launch specifically (not traced here — this is exactly the
next step for a Governator-focused session).

## Reproduction (still live and ready to use)

`ironclad-forge`'s `contracts/examples/phase1-demo-killed.yaml` currently
has `agent: codex`, a valid signed containment override, and reproduces
this 3/3:

```bash
cd /mnt/e/ironclad-lab/ironclad-forge
gov run contracts/examples/phase1-demo-killed.yaml
# → "run: descendant containment: backend stage did not confirm descendant extinction"
# real error in: ~/.governator/transcripts/phase1-demo-killed-<run_id>.jsonl
```

A **minimal** repro (isolating this from anything ironclad/UE-specific)
would be worth building in a Governator session — any effectful `surgeon`
contract with `agent: codex` under `local_effectful_tiering: enforce`
should reproduce it, since the failure is at codex's own process launch,
before the task prompt is ever read. Not built here — out of scope for
this session (ironclad-forge, not governator).

## Impact / open question for Jeremy

This may affect **every** `agent: codex` contract on this host under
`enforce` mode, not just ironclad's fixture — worth checking whether any
other project's codex-backed contracts have quietly been failing the same
way. `agent: opencode` is unaffected by this specific mechanism (different
launch path, per point 1 above).

## Suggested next steps for a Governator session

1. Confirm whether `closureRoot` is added to the Landlock ruleset's
   allowed-execute roots anywhere (`internal/enforce`, wherever `ROBinds`/
   read-roots get composed for `composeBackendLaunch`).
2. If it's missing: either declare the closure dir as a `ROBind`/read+exec
   root the same way `ROBinds`/`ConsumedDst` already are (workspace-
   relative placeholder + bind-mount before the ruleset is built), or
   relocate `buildFrozenNodeClosure`'s temp dir to somewhere already inside
   the declared sandbox roots.
3. Separately: `internal/runtime/runtime.go`'s `ar.DescendantsGone` check
   (~line 3645) should surface the backend's actual launch error (it's
   already captured — it's in the transcript) instead of the generic
   "did not confirm descendant extinction" message when the failure is a
   launch failure, not an extinction-timeout. Two different failure modes
   sharing one boolean and one message cost real debugging time here.

## Evidence trail (for anyone re-verifying)

- `gov health` showed every backend `CLOSED` (0 consecutive failures)
  throughout — this failure class doesn't trip the circuit breaker.
- `gov failures` never lists these codex attempts at all (the early
  `return RunRecord{}, ...` in runtime.go apparently bypasses whatever
  records a run into that table).
- Three run IDs, three transcripts, byte-for-byte same shape:
  - `phase1-demo-killed-1786000750527233587`
  - `phase1-demo-killed-1786001201164722488`
  - `phase1-demo-killed-1786001276967496569`
- `mount | grep /tmp` on this host shows no blanket `noexec` — a plain
  `chmod +x` binary placed in `/tmp` and exec'd directly (outside any
  Governator sandbox) runs fine. The denial is specific to the sandboxed
  launch path, not the host's `/tmp` mount.
