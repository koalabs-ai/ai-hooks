package guard

// Options tunes one check for programs that embed the guard (import
// github.com/koalabs-ai/ai-hooks/pkg/guard instead of running the binary).
type Options struct {
	// Cwd is the directory the command will run in. When set, the guard also
	// resolves paths (symlinks, ~, $HOME, a leading cd) before it decides, which
	// the protected-path rule needs.
	Cwd string
	// StructuralOnly skips the data-driven redact rules and runs only the
	// structural analysis (files, variables, env dumps, xtrace, curl -v, background).
	StructuralOnly bool
	// NoOverride ignores the override comments (# noredact, # ai-hooks: ok).
	NoOverride bool
	// Strict reads the command several ways (comments kept as text, Unicode
	// spaces as plain spaces) and blocks if any reading blocks. It is never looser
	// than the default, and matches guards that scanned the raw text.
	Strict bool
}

// Checker is a guard built once and reused: embedded rules, then the user
// rules file (empty path: none), then Extra.
type Checker struct{ e *engine }

// NewChecker builds a Checker. rulesPath may be empty; extra may be nil.
// A non-nil error is a warning (a bad regex was skipped); the Checker still works.
func NewChecker(rulesPath string, extra *Config) (*Checker, error) {
	e, err := newEngineExtra(rulesPath, extra)
	if e == nil {
		return nil, err
	}
	return &Checker{e: e}, err
}

// Check decides one command.
func (c *Checker) Check(cmd string, o Options) Result { return c.e.decideOpts(cmd, false, o) }
