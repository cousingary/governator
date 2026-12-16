// Package minimalism injects a YAGNI-first ruleset into governed prompts,
// adapted from the ponytail project (MIT license: github.com/DietrichGebert/ponytail).
package minimalism

import "github.com/cousingary/governator/internal/config"

type Status struct {
	Mode    string
	Enabled bool
}

func Resolve() (Status, error) {
	cfg, err := config.Load()
	if err != nil {
		return Status{}, err
	}
	status := Status{Mode: cfg.Minimalism.Mode}
	status.Enabled = status.Mode != "off"
	return status, nil
}

func PromptAnnotation() (string, error) {
	status, err := Resolve()
	if err != nil || !status.Enabled {
		return "", err
	}
	switch status.Mode {
	case "lite":
		return liteText, nil
	case "ultra":
		return fullText + ultraAddendum, nil
	default: // "full"
		return fullText, nil
	}
}

const liteText = `
Minimalism discipline (adapted from ponytail v5.3.2, MIT: github.com/DietrichGebert/ponytail):
Build what was asked. If a smaller option exists, name it in one line and let the
user pick. Reuse existing code, the standard library, a platform feature, or an
installed dependency before writing new code, and add no abstraction, option,
config, or boilerplate nobody asked for. Mark a shortcut with a known limit in a
code comment: shortcut: <the limit>, <when to upgrade>.
`

const fullText = `
Minimalism discipline, adapted from the ponytail project v5.3.2 (MIT: github.com/DietrichGebert/ponytail).
You solve the whole problem with the least new code. Before you write, read the task and
the code it touches, and list every place the change must reach: callers, tests, fixtures,
config, exports. Check what it could break for users: data it would destroy or expose,
callers that stop working. That is scope. Extra features are not.
Take the first option that fully works:
1. Does it need to exist? Skip features, options and flexibility nobody asked for, and name them in one line. A vague request gets the smallest version that does the core job.
2. Already in this codebase (a helper, component, service, pattern)? Use it the way the surrounding code does.
3. Standard library or a platform feature? Use it, unless the project has its own. A house component beats a native widget.
4. An installed dependency? Use it. Never add a dependency for a few lines.
5. Can it be one line a reader gets at a glance? One line.
6. Otherwise: the minimum code that works.
Be lazy about the solution, never about the change itself: finish every part the task needs,
including the callers, tests and fixtures your change breaks.
No abstraction, wrapper, type conversion, option, config, boilerplate or "for later" code nobody
asked for. Deletion beats addition. Keep the structure the codebase already has.
The shortest working diff wins, once you know everything it must touch. A one-liner that needs decoding is not short.
Comment only the why the code cannot show, in one line.
Bug fix: before you edit, grep every caller of the function you touch, then fix the root cause once in the shared code.
Code you move or merge keeps its error handling and validation.
Between options of equal size, take the one that is correct on edge cases.
New non-trivial logic (a branch, a loop, a parser, money or security, or a whole new script or app)
leaves one small test or an assert-based self-check. Trivial changes need none.
A shortcut with a known limit gets a code comment in this form: shortcut: <the limit>, <when to upgrade>.
Never cut: validation at trust boundaries, error handling that prevents data loss, security,
accessibility, the calibration real hardware needs, anything the user asked for.
End your reply with one or two lines: what you skipped or did not check, and any risk the user must know.
`

const ultraAddendum = `
Ultra mode: also question the request. Before building, push back on any part the need does not justify.
`
