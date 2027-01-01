# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.0] - 2027-01-01

### Added
- **Claude Code: every tool.** `ai-hooks install claude` now redacts the output of every tool (`Read`, `Grep`, `WebFetch`, MCP tools...), not only `Bash`. **Run `ai-hooks install claude` again to get it**; `ai-hooks status` reports an older setup as PARTLY PROTECTED and exits 1.
- **New rule `read-secret-file`.** Claude Code's `Read` and `Grep`, and Gemini CLI's file tools, are refused on a secrets file (`.env`, `~/.aws/credentials`, a symlink to one...) with the safe command to use instead. Turn it off with `"disable": ["read-secret-file"]`. Programs that embed the guard: `guard.CheckFile`.
- **A mask is not written over a secret.** An edit that carries the `<REDACTED:...>` marker of a value the file really holds is refused (Claude Code, Gemini CLI, Codex `apply_patch`).
- **Codex CLI and Gemini CLI: output redaction**, and both checked with the real program (Codex 0.180.0, Gemini 0.43.0) against a scripted model. Codex ignores a hook until you trust it with `/hooks`; `install` and `status` now say so.
- **Base64.** A base64 run that decodes to text with a secret in it is replaced (`base64-secret`): standard or URL-safe, padded or not, and wrapped over several lines when the text is redacted as a whole. Not looked into: base64 of UTF-16 text, a run glued to a URL path, a key cut by a line break in lines under 60 characters or of a width that is not a multiple of 4, and more than 2 MB of encoded text at once. Corpus: 128/128 detected, 0/48 false alarms, 3 known misses.
- **Globs.** `cat .e*` and similar globs that expand to a secrets file are blocked like the file itself.
- **Failed commands in Claude Code.** Its hooks cannot change the output of a failed command; when that output holds a secret the model is told not to repeat it and to ask for a rotation.
- **Signed releases.** Each archive gets a build attestation: `gh attestation verify FILE -R koalabs-ai/ai-hooks`.

### Fixed
- Images and PDFs returned by a tool pass through the redactor untouched.
- Large integers in a tool's result keep all their digits when the result is redacted.

## [0.2.0] - 2026-12-07

### Added
- **pi coding agent.** `ai-hooks install pi` writes an extension to `~/.pi/agent/extensions/ai-hooks.ts` (or `.pi/extensions/` with `--project`; honours `PI_CODING_AGENT_DIR`). It blocks risky `bash` commands and redacts the result of every tool, so pi's own `read`, `grep`, `find` and `ls` output is covered too. Verified on pi 0.72.1 in a live session.
- **`ai-hooks status`.** Lists the agents found on `PATH` and, for each one, whether the ai-hooks hooks are in place (user config, and the project's with `--project`) and whether the binary they run still exists. `--all` shows every harness, `--json` for scripts; exit 1 when an agent is unprotected or a hook is broken.
- **Importable packages.** `internal/guard` and `internal/redact` moved to `pkg/guard` and `pkg/redact` so other programs can embed them in-process (no extra process start). The CLI is unchanged.
- **Guard API.** `guard.NewChecker(rulesPath, extra *Config)` and `Checker.Check(cmd, Options)`; `Options{Cwd, StructuralOnly, NoOverride, Strict}` (see `docs/EMBEDDING.md`).
- **New rule `protected-path`** (opt-in via `protected_paths` in the rules file or `Config`): refuses any command that touches a listed path, by real path (symlinks, `~`, `$HOME`, relative paths, a `cd` earlier on the line), unless the command is path-only, trusted, or a names-only reader. New rules-file keys: `protected_paths`, `protected_copy_only`, `protected_trusted_commands`, `protected_trusted_roots`, `not_secret_files`.
- **Password written with a label** (`password-label` detector): `new password: ...`, `contraseña ...`, `clave ...`, `pwd ...` and password columns in tables are redacted in default mode (not in compatibility mode). Corpus: 127/127 detected, 0/45 false alarms.
- **Aliases.** With `Options.Cwd`, a symlink that resolves to a secrets file is treated as that file.

### Changed
- **Start-up.** The fixed patterns are compiled on first use, not at program start: a program that imports `pkg/guard` pays nothing in the runs that never call it (about 4 ms saved per process).

### Fixed
- `ai-hooks --version` after `go install ...@vX.Y.Z` prints that version instead of `0.1.0-dev` (it reads the tag Go embeds in the binary).
- `protected_trusted_roots` given through a symlink (for example under `/var` on macOS, which is `/private/var`) now trust their scripts: the roots are resolved like the script paths.
- A `sed 's/=.*@/=@/'` that keeps part of the value is no longer a safe sink (the three delimiters must be the same character); `--include=GLOB` is a filter, not a file (a literal `--include=.env` still counts); an empty rules file is not an error.

### Notes
- Compatibility: `redact` output unchanged; default decisions unchanged except the two fixes above.

## [0.1.0] - 2026-11-14

First public release.

### Added
- **Command guard.** Refuses risky commands before they run (reading `.env` and credential files, `journalctl -u`, container inspection, `printenv`, `kubectl get secret`, cloud CLIs that print tokens, secret managers, shell history, and the same inside `ssh`, `sh -c`, `eval`, heredocs and `$(...)`) with a one-line fix. 33 rules; `ai-hooks rules list` shows them. Custom rules via a JSON file.
- **Output redactor.** A stdin-to-stdout filter with 113 detectors (cloud, AI providers, code hosts, payments, infrastructure, private keys, JWTs, passwords in URLs, high-entropy `NAME=value`). The same secret always gets the same fingerprint (`<REDACTED:type:fingerprint>`); it sees through ANSI codes, zero-width characters, escapes and UTF-16. `--stream` for live logs.
- **Harness adapters.** `ai-hooks install` for Claude Code, opencode and Kimi Code (verified in live sessions), plus Codex CLI, Cursor, Gemini CLI, Copilot CLI, Windsurf and Devin (implemented from vendor docs, not run).
- **MCP server** (`ai-hooks mcp`) with the tools `guard`, `redact`, `scan` and `safe_run`.
- **Shell use.** `ai-hooks exec -- cmd`, `cmd | ai-hooks redact`, `ai-hooks shell-init`.
- **Scanner.** `ai-hooks scan` with text, JSON and SARIF 2.1.0 output; exit code 1 on findings.
- GitHub Action, agent skill, Claude Code plugin, machine-readable output (`rules list --json`, `rules schema`) and documented exit codes.
- Release builds for Linux, macOS and Windows (amd64, arm64) with checksums and SBOMs.

### Notes
- No network access and no telemetry.
- It is not a guarantee, a sandbox or a secret manager; see the limits in the README.

[Unreleased]: https://github.com/koalabs-ai/ai-hooks/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/koalabs-ai/ai-hooks/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/koalabs-ai/ai-hooks/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/koalabs-ai/ai-hooks/releases/tag/v0.1.0
