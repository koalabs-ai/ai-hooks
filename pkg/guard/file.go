package guard

import (
	"path"
	"regexp"
	"strings"
)

// fileRule is the rule id of a secrets file opened with an agent's own file tool.
const fileRule = "read-secret-file"

// codeFile: source files whose name merely contains .env (config.env.ts).
var codeFile = lazyRe(`(?i)\.(?:[cm]?[jt]sx?|py|go|rb|rs|java|php|md)$`)

var templateFile = lazyRe(`(?i)\.env\.(?:schema|defaults?)$`)

var virtualenv = regexp.MustCompile(`(^|/)\.env/((?:lib|lib64|bin|include|share|Lib|Scripts)/)`)

// CheckFile decides whether an agent's own file tool (Read, Grep...) may open a
// file. It applies the rules that `cat FILE` would meet, to the path as given and
// to the file it really is (symlinks followed), and reports them as
// "read-secret-file". A relative path is taken from cwd.
func CheckFile(file, cwd string) Result {
	e, _ := getEngine()
	if e == nil {
		return Result{}
	}
	return e.checkFile(file, cwd)
}

// CheckFile is the same decision with this Checker's rules.
func (c *Checker) CheckFile(file, cwd string) Result { return c.e.checkFile(file, cwd) }

func (e *engine) checkFile(file, cwd string) Result {
	if file == "" || len(file) > 1<<16 || e.disabled[fileRule] {
		return Result{}
	}
	abs := normpath(joinPath(cwd, expandUser(file)))
	seen := map[string]bool{}
	for _, p := range []string{file, abs, realpath(abs)} {
		if seen[p] || codeFile.MatchString(p) {
			continue
		}
		seen[p] = true
		if templateFile.MatchString(p) {
			continue
		}
		// a virtualenv may be called .env; words in a path are not a command
		q := strings.ReplaceAll(virtualenv.ReplaceAllString(p, "${1}env/$2"), " ", "/")
		r := e.decideOpts("cat "+shellQuote(q), false, Options{Cwd: cwd, NoOverride: true})
		if r.Blocked {
			return Result{Blocked: true, Rule: fileRule, Kind: "file", Detail: file + " holds secrets"}
		}
	}
	return Result{}
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// CheckGlob is CheckFile for a file-name pattern (the glob of a search tool).
func CheckGlob(glob, cwd string) Result {
	if strings.HasPrefix(glob, "!") { // leaves files out
		return Result{}
	}
	e, _ := getEngine()
	if e == nil || e.disabled[fileRule] {
		return Result{}
	}
	for _, w := range expandBraces(glob) {
		if r := e.checkFile(w, cwd); r.Blocked || globHitsSecret(w) {
			return Result{Blocked: true, Rule: fileRule, Kind: "file", Detail: glob + " matches files that hold secrets"}
		}
	}
	return Result{}
}

// secretNames are the file names a shell glob is tried against: a glob is
// expanded by the shell, so its text (`cat .e*`) does not look like the file.
var secretNames = []string{".env", ".env.local", ".env.production", ".env.development", ".netrc", ".npmrc", ".pgpass", ".pypirc",
	".git-credentials", "id_rsa", "id_ed25519", "id_ecdsa", "credentials", ".aws/credentials", ".kube/config", ".docker/config.json"}

var globLiteral = regexp.MustCompile(`\[[^\]]*\]|[*?]`)

// globHitsSecret reports whether one glob word can expand to a secrets file. It
// follows the shell: a leading dot has to be written out, so `*` does not match
// .env. A name without a dot needs three literal characters, so `*s` is not one.
func globHitsSecret(w string) bool {
	w = strings.ReplaceAll(w, "[!", "[^")
	parts := strings.Split(w, "/")
	base := parts[len(parts)-1]
	if !strings.ContainsAny(base, "*?[") {
		return false
	}
	dot := strings.HasPrefix(base, ".")
	if !dot && len(globLiteral.ReplaceAllString(base, "")) < 3 {
		return false
	}
	for _, n := range secretNames {
		dir, name := path.Split(n)
		if strings.HasPrefix(name, ".") != dot || dir != "" && (len(parts) < 2 || parts[len(parts)-2]+"/" != dir) {
			continue
		}
		if ok, err := path.Match(base, name); err == nil && ok {
			return true
		}
	}
	return false
}

// expandBraces expands {a,b} like the shell, up to a small number of words.
func expandBraces(w string) []string {
	out := []string{w}
	if len(w) > 1024 || strings.Count(w, ",") > 32 { // not something a person or an agent writes
		return out
	}
	for n := 0; n < 4; n++ {
		var next []string
		changed := false
		for _, x := range out {
			i := strings.LastIndexByte(x, '{')
			j := -1
			if i >= 0 {
				j = strings.IndexByte(x[i:], '}')
			}
			if j < 0 || !strings.Contains(x[i:i+j], ",") || len(next) > 64 {
				next = append(next, x)
				continue
			}
			changed = true
			for _, alt := range strings.Split(x[i+1:i+j], ",") {
				next = append(next, x[:i]+alt+x[i+j+1:])
			}
		}
		out = next
		if !changed {
			break
		}
	}
	return out
}

// patternFirst are commands whose first argument is a pattern or a program, not a
// file, unless a flag gives it; globValue are flags followed by a file pattern.
var (
	patternFirst = set("grep", "egrep", "fgrep", "rg", "ugrep", "sed", "awk", "gawk", "mawk", "jq", "yq", "perl", "tr")
	globValue    = set("-g", "--glob", "--iglob", "--include", "--exclude", "-name", "-iname")
	exprNext     = lazyRe(`^(?:-[A-Za-z]*[ef]|--(?:regexp|expression|file))$`) // the next word is the pattern
	exprHere     = lazyRe(`^(?:-[A-Za-z]*?[ef].+|--(?:regexp|expression|file)=.*)$`)
)

// globbedSecretFiles returns the unquoted words of a stage that the shell can
// expand to a secrets file.
func globbedSecretFiles(stage string) []string {
	if !strings.ContainsAny(stage, "*?[{") {
		return nil
	}
	words := strings.Fields(quoted.ReplaceAllString(stage, "''"))
	cmd := cmdWord(stage)
	var out []string
	seenCmd, args, skip := false, 0, false
	for _, w := range words {
		if !seenCmd {
			seenCmd = w[strings.LastIndexByte(w, '/')+1:] == cmd
			continue
		}
		if skip {
			skip = false
			continue
		}
		if strings.HasPrefix(w, "-") {
			switch {
			case patternFirst[cmd] && exprNext.MatchString(w):
				skip = true
				args++
			case patternFirst[cmd] && exprHere.MatchString(w):
				args++
			case cmd != "cat":
				skip = globValue[w]
			}
			continue
		}
		args++
		if args == 1 && patternFirst[cmd] && !strings.HasPrefix(w, "<") {
			continue
		}
		w = strings.Trim(w, "<>();&")
		for _, x := range expandBraces(w) {
			if base := x[strings.LastIndexByte(x, '/')+1:]; strings.ContainsAny(base, "'$=") {
				continue
			}
			if globHitsSecret(x) || x != w && !strings.ContainsAny(x, "*?[") && contains(secretNames, x[strings.LastIndexByte(x, '/')+1:]) {
				out = append(out, w)
				break
			}
		}
	}
	return out
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
