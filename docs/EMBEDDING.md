# Using the guard as a Go library

```go
import "github.com/koalabs-ai/ai-hooks/pkg/guard"

c, _ := guard.NewChecker("", &guard.Config{
    SecretPaths: []string{`vault/[^\s'"|;&)]+`},      // more files that hold secrets
    Redactors:   []string{`my-redactor\.py`},         // commands piped through this are fine
    Allow:       []string{`# guard: ok`},             // a command with this text is never blocked
    ProtectedPaths: []guard.ProtectedPath{            // opt-in: files an agent must never touch
        {Match: `(?:^|/)vault(?:/|$)`},
        {Match: `(?:^|/)\.ssh/[^/]+$`, Unless: `(?:^|/)\.ssh/(?:config$|known_hosts|[^/]*\.pub$)`},
    },
    ProtectedCopyOnly:        []string{`(?:^|/)[\w.-]*\.env(?:\.[\w-]+)?$`}, // only cp/scp/curl/base64... are refused
    ProtectedTrustedCommands: []string{"my-vault-tool"},
    ProtectedTrustedRoots:    []string{"/opt/tools/"},
    NotSecretFiles:           []string{`registry\.ya?ml$`},
})
r := c.Check(cmd, guard.Options{Cwd: workdir, StructuralOnly: true, NoOverride: true, Strict: true})
if r.Blocked { /* r.Rule, r.Detail */ }
```

`Options`

| field | meaning |
|---|---|
| `Cwd` | the directory the command runs in; turns on path resolution (symlinks, `~`, `$HOME`, a `cd` earlier on the line) for `protected-path` and for aliases to secrets files |
| `StructuralOnly` | skip the data-driven redact rules; run only the shell-aware rules |
| `NoOverride` | ignore the `# noredact` / `# ai-hooks: ok` comments (your `Allow` regexes still apply) |
| `Strict` | read the command several ways (comments kept as text, Unicode spaces as plain spaces) and block if any reading blocks; never looser than the default |

The `protected-path` rule is off until `ProtectedPaths` lists something and `Cwd` is set. A command that touches a protected path is blocked unless it is path-only (`ls`, `stat`, `wc`, `chmod`...), a trusted command or script, or a names-only reader (`cut -d= -f1`, `grep -c`...). `find` is allowed unless it uses `-exec`, `-delete` or `xargs`. Copiers (`cp`, `scp`, `curl`, `base64`, interpreters...) are always blocked.

The package uses only the standard library and fails open: a panic or a command too large to analyse allows.

## Files opened without a shell

`guard.CheckFile(path, cwd)` (and `Checker.CheckFile`) decides whether an agent's own file tool may open a file: it applies the rules `cat FILE` would meet, follows symlinks, and reports `read-secret-file`.
