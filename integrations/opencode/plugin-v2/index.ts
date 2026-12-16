import { spawnSync } from "node:child_process";

// OpenCode 2 port of ../plugin/index.ts (V1 stays beside it, untouched).
// V2 tool ids: shell (command, workdir), edit/write (path), patch (patchText
// with "*** Add|Update|Delete File: <path>" sections), plus read/glob/grep/...

type GateDecision = {
	allow: boolean;
	reason: string;
	finding: string;
};

function check(payload: string): GateDecision {
	const result = spawnSync("gov", ["gate", "check"], {
		input: payload,
		encoding: "utf8",
		timeout: 2000,
	});
	if (result.status !== 0 || !result.stdout.trim()) {
		// Fail closed: a gate we cannot reach is a gate that denies.
		return { allow: false, reason: "governator gate unavailable", finding: "" };
	}
	return JSON.parse(result.stdout) as GateDecision;
}

// Embassy VPS-coordination lock check. Fails OPEN (never blocks) on any
// failure — same guarantee embassy_coordination_hook.py itself makes.
function checkEmbassy(toolName: string, command: string, filePath: string): { deny: boolean; reason: string } {
	try {
		const payload = JSON.stringify({
			tool_name: toolName,
			tool_input: { command, file_path: filePath },
		});
		const result = spawnSync("python3", ["/home/lam/.claude/hooks/embassy_coordination_hook.py"], {
			input: payload,
			encoding: "utf8",
			timeout: 10000,
		});
		const out = result.stdout?.trim();
		if (!out) return { deny: false, reason: "" };
		const hso = JSON.parse(out)?.hookSpecificOutput;
		if (hso?.permissionDecision === "deny") {
			return { deny: true, reason: hso.permissionDecisionReason ?? "Embassy coordination lock" };
		}
		return { deny: false, reason: "" };
	} catch {
		return { deny: false, reason: "" };
	}
}

const EMBASSY_TOOL: Record<string, string> = { shell: "Bash", edit: "Edit", write: "Write", patch: "Edit" };

// Every file a patch touches, so each one hits the protected-paths check.
function patchPaths(patchText: string): string[] {
	const paths: string[] = [];
	for (const m of patchText.matchAll(/^\*\*\* (?:Add|Update|Delete) File: (.+)$/gm)) paths.push(m[1].trim());
	for (const m of patchText.matchAll(/^\*\*\* Move to: (.+)$/gm)) paths.push(m[1].trim());
	return paths;
}

function str(v: unknown): string {
	return typeof v === "string" ? v : "";
}

export default {
	id: "governator.gate",
	async setup(ctx: any) {
		const directory: string = ctx.location.directory;

		// Primary gate: fires on every tool call regardless of the permission policy.
		await ctx.tool.hook("execute.before", (event: any) => {
			const tool = String(event.tool ?? "").toLowerCase();
			const args = (event.input && typeof event.input === "object" ? event.input : {}) as Record<string, unknown>;
			const command = str(args.command);
			const cwd = str(args.workdir) || directory;
			// patch -> gate once per affected path as an edit; everything else once.
			const targets: Array<{ tool: string; path: string }> =
				tool === "patch"
					? patchPaths(str(args.patchText)).map((p) => ({ tool: "edit", path: p }))
					: [{ tool, path: str(args.path) || str(args.filePath) }];
			// A patch we cannot parse must not slip through ungated.
			if (tool === "patch" && targets.length === 0) {
				throw new Error("Governator denied: unparseable patch (no file sections)");
			}
			for (const t of targets) {
				const decision = check(JSON.stringify({ tool: t.tool, command, path: t.path, cwd }));
				if (!decision.allow) throw new Error(`Governator denied: ${decision.reason}`);
				const embassyTool = EMBASSY_TOOL[t.tool];
				if (embassyTool) {
					const embassy = checkEmbassy(embassyTool, command, t.path);
					if (embassy.deny) throw new Error(embassy.reason);
				}
			}
		});

		// Audit trail: same shared ledger as Claude Code and Codex. Best-effort,
		// never throws, never blocks.
		await ctx.tool.hook("execute.after", (event: any) => {
			const tool = String(event.tool ?? "").toLowerCase();
			const toolName = EMBASSY_TOOL[tool];
			if (!toolName) return;
			const args = (event.input && typeof event.input === "object" ? event.input : {}) as Record<string, unknown>;
			const filePath = tool === "patch" ? patchPaths(str(args.patchText)).join(",") : str(args.path);
			try {
				spawnSync("python3", ["/home/lam/.claude/hooks/harness_audit.py"], {
					input: JSON.stringify({
						tool_name: toolName,
						tool_input: { command: str(args.command), file_path: filePath },
						tool_response: { error: event.status === "error" ? String(event.error?.message ?? "error") : null },
					}),
					encoding: "utf8",
					timeout: 3000,
				});
			} catch {
				// Never let audit logging affect the tool call itself.
			}
		});
	},
};
