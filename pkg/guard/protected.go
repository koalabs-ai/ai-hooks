package guard

import (
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
)

// Protected paths (rule "protected-path").
//
// The structural rules A-F look at what a command PRINTS. This one is the other
// half for an agent that must never read some files at all (a vault directory,
// private keys, a credentials file): a command that touches such a path in any
// way (copy it, link it, `find -exec cat`, `python3 -c "open(...)"`, base64,
// scp...) is refused, unless the command is path-only (ls, stat, wc, chmod...),
// a trusted program, or a names-only reader. Every path-looking token is
// resolved (~, $HOME, relative to the cwd, a `cd` earlier on the line, symlinks)
// and tested by its real path too, so an alias does not help.
//
// The rule is off until the rules file or the embedding program lists
// protected_paths, and it needs Options.Cwd.

// ProtectedPath is one protected-path pattern: Match (RE2) is tested against the
// path as written, as normalised and as resolved; a path that also matches Unless
// is not protected (RE2 has no negative lookahead, so exceptions are explicit).
type ProtectedPath struct {
	Match  string `json:"match"`
	Unless string `json:"unless,omitempty"`
}

type protPath struct{ m, u *regexp.Regexp }

var (
	pathToken   = regexp.MustCompile(`[~$./\p{L}\p{N}_@%+=,:{}*?\[\]-]*[/~][~$./\p{L}\p{N}_@%+=,:{}*?\[\]-]*|[\p{L}\p{N}_.-]*\.env(?:\.[\p{L}\p{N}_-]+)?\b`)
	envFile     = regexp.MustCompile(`(?:^|/)[\p{L}\p{N}_.-]*\.env(?:\.[\p{L}\p{N}_-]+)?$`)
	interpHD    = regexp.MustCompile(`(?:^|[^\p{L}\p{N}_-])(?:python3?|node|perl|ruby|php|lua|(?:ba|z|da)?sh)\b[^\n|;&]*<<`)
	cdStage     = regexp.MustCompile(`^\s*cd\s+(\S+)`)
	varAssign   = regexp.MustCompile(`^\s*(?:export\s+)?[A-Za-z_]\w*=`)
	dashCArg    = regexp.MustCompile(`\s-c\s`)
	findExec    = regexp.MustCompile(`\s-(?:exec|execdir|ok|okdir|fprint\w*|fls|delete)\b`)
	xargsPipe   = regexp.MustCompile(`\|\s*xargs`)
	envAssignRe = regexp.MustCompile(`^[A-Za-z_]\w*=`)

	envCopiers = set("cp", "ln", "rsync", "scp", "install", "tar", "zip", "dd", "base64", "xxd", "curl", "wget")
	pathOnly   = set("ls", "stat", "test", "[", "[[", "readlink", "realpath", "wc", "du", "df", "cd", "pwd", "touch", "mkdir", "chmod", "chown",
		"chgrp", "mv", "rmdir", "true", "false", "dirname", "basename", "git", "echo", "printf", "namei", "findmnt", "lsof",
		"setfacl", "getfacl", "cut", "grep", "sed", "awk")
	readersNamesOnly = set("cut", "grep", "sed", "awk")
	copiers          = set("cp", "ln", "rsync", "scp", "install", "tar", "zip", "unzip", "7z", "dd", "tee", "curl", "wget", "gpg", "openssl",
		"sqlite3", "base64", "xxd", "split", "cpio", "pax", "sftp", "nc", "ncat", "socat", "mail", "sendmail", "koalang",
		"python", "python3", "node", "perl", "ruby", "php", "lua", "bash", "sh", "zsh", "dash", "xargs", "eval")
	interpWords = set("python", "python3", "bash", "sh")
)

func set(a ...string) map[string]bool {
	m := make(map[string]bool, len(a))
	for _, s := range a {
		m[s] = true
	}
	return m
}

func (e *engine) protectedMatch(p string) bool {
	for _, pp := range e.protected {
		if pp.m.MatchString(p) && (pp.u == nil || !pp.u.MatchString(p)) {
			return true
		}
	}
	return false
}

func (e *engine) notSecret(p string) bool {
	if notSecretFile.MatchString(p) {
		return true
	}
	for _, re := range e.notSecretExtra {
		if re.MatchString(p) {
			return true
		}
	}
	return false
}

// ---- path helpers with the semantics of Python's os.path (the original guard)

func expandUser(p string) string {
	if !strings.HasPrefix(p, "~") {
		return p
	}
	i := strings.IndexByte(p, '/')
	if i < 0 {
		i = len(p)
	}
	name, rest := p[1:i], p[i:]
	if name == "" {
		h := os.Getenv("HOME")
		if h == "" {
			if u, err := user.Current(); err == nil {
				h = u.HomeDir
			} else {
				return p
			}
		}
		return strings.TrimRight(h, "/") + rest
	}
	if u, err := user.Lookup(name); err == nil {
		return strings.TrimRight(u.HomeDir, "/") + rest
	}
	return p
}

func joinPath(a, b string) string {
	if strings.HasPrefix(b, "/") {
		return b
	}
	if a == "" || strings.HasSuffix(a, "/") {
		return a + b
	}
	return a + "/" + b
}

// normpath is posixpath.normpath (keeps exactly two leading slashes).
func normpath(p string) string {
	if p == "" {
		return "."
	}
	initial := 0
	if strings.HasPrefix(p, "/") {
		initial = 1
		if strings.HasPrefix(p, "//") && !strings.HasPrefix(p, "///") {
			initial = 2
		}
	}
	var out []string
	for _, c := range strings.Split(p, "/") {
		if c == "" || c == "." {
			continue
		}
		if c != ".." || (initial == 0 && len(out) == 0) || (len(out) > 0 && out[len(out)-1] == "..") {
			out = append(out, c)
		} else if len(out) > 0 {
			out = out[:len(out)-1]
		}
	}
	r := strings.Join(out, "/")
	if initial > 0 {
		r = strings.Repeat("/", initial) + r
	}
	if r == "" {
		return "."
	}
	return r
}

// realpath resolves symlinks of the part of p that exists and keeps the rest
// (os.path.realpath, non-strict).
func realpath(p string) string {
	if !strings.HasPrefix(p, "/") {
		if wd, err := os.Getwd(); err == nil {
			p = joinPath(wd, p)
		}
	}
	rest := strings.Split(p, "/")
	cur := "/"
	links := 0
	for len(rest) > 0 {
		c := rest[0]
		rest = rest[1:]
		if c == "" || c == "." {
			continue
		}
		if c == ".." {
			cur = filepath.Dir(cur)
			continue
		}
		next := joinPath(cur, c)
		fi, err := os.Lstat(next)
		if err != nil {
			cur = next
			continue
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			cur = next
			continue
		}
		links++
		if links > 40 {
			return normpath(p)
		}
		t, err := os.Readlink(next)
		if err != nil {
			cur = next
			continue
		}
		if strings.HasPrefix(t, "/") {
			cur = "/"
		}
		rest = append(strings.Split(t, "/"), rest...)
	}
	return normpath(cur)
}

// pyShlex is shlex.split(s, comments=False) in POSIX mode; ok is false where
// Python raises ValueError (open quote, trailing backslash).
func pyShlex(s string) (toks []string, ok bool) {
	var tok []byte
	have := false
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			if have {
				toks = append(toks, string(tok))
				tok, have = nil, false
			}
			i++
		case c == '\\':
			if i+1 >= len(s) {
				return nil, false
			}
			tok = append(tok, s[i+1])
			have = true
			i += 2
		case c == '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return nil, false
			}
			tok = append(tok, s[i+1:i+1+j]...)
			have = true
			i += j + 2
		case c == '"':
			i++
			closed := false
			for i < len(s) {
				d := s[i]
				if d == '"' {
					closed = true
					i++
					break
				}
				if d == '\\' {
					if i+1 >= len(s) {
						return nil, false
					}
					if n := s[i+1]; n == '"' || n == '\\' {
						tok = append(tok, n)
						i += 2
						continue
					}
				}
				tok = append(tok, d)
				i++
			}
			if !closed {
				return nil, false
			}
			have = true
		default:
			tok = append(tok, c)
			have = true
			i++
		}
	}
	if have {
		toks = append(toks, string(tok))
	}
	return toks, true
}

func shlexSplit(st string) []string {
	if t, ok := pyShlex(st); ok {
		return t
	}
	return strings.Fields(st)
}

func (e *engine) realOf(tok, cwd, home string) (text, real string) {
	t := strings.ReplaceAll(strings.ReplaceAll(tok, "${HOME}", home), "$HOME", home)
	if envAssignRe.MatchString(t) {
		t = t[strings.IndexByte(t, '=')+1:]
	}
	text = normpath(joinPath(cwd, expandUser(t)))
	return text, realpath(text)
}

func splitEq(tok string) string { // tok.split("=", 1)[-1]
	if i := strings.IndexByte(tok, '='); i >= 0 {
		return tok[i+1:]
	}
	return tok
}

func (e *engine) protectedHits(st, cwd string, copier bool) []string {
	home := expandUser("~")
	toks := pathToken.FindAllString(st, -1)
	if copier {
		plain := map[string]bool{}
		for _, t := range pathToken.FindAllString(quoted.ReplaceAllString(st, "''"), -1) {
			plain[t] = true
		}
		var keep []string
		for _, t := range toks {
			if !e.envFileLike(strings.Trim(t, "'\"`,;()")) || plain[t] {
				keep = append(keep, t)
			}
		}
		toks = keep
	}
	var hits []string
	for _, tok := range toks {
		tok = strings.Trim(tok, "'\"`,;()")
		if tok == "" || strings.HasPrefix(tok, "-") {
			continue
		}
		for _, cand := range []string{tok, splitEq(tok)} {
			if cand == "" {
				continue
			}
			text, real := e.realOf(cand, cwd, home)
			for _, p := range []string{cand, text, real} {
				if (e.protectedMatch(p) || copier && e.envFileLike(p)) && !e.notSecret(p) {
					hits = append(hits, p)
					break
				}
			}
		}
	}
	return hits
}

// envFileLike: a path that only the copiers may not touch (protected_copy_only).
func (e *engine) envFileLike(p string) bool {
	for _, re := range e.copyOnly {
		if re.MatchString(p) {
			return true
		}
	}
	return false
}

// resolvedSecretFiles is rule A by REAL path: an alias (symlink) whose text does
// not look secret but resolves to a secret file is that file. It only adds
// matches (it only tightens).
func (e *engine) resolvedSecretFiles(st, cwd string) []string {
	toks := shlexSplit(st)
	var out []string
	seen := map[string]bool{}
	for _, tok := range toks {
		for _, cand := range []string{tok, splitEq(tok)} {
			if cand == "" || strings.HasPrefix(cand, "-") || strings.ContainsAny(cand, "*?[{`$") || seen[cand] {
				continue
			}
			seen[cand] = true
			text := normpath(joinPath(cwd, expandUser(cand)))
			real := realpath(text)
			if real != text {
				for _, f := range e.secretFiles(" " + real + " ") {
					out = append(out, strings.TrimSpace(f))
				}
			}
		}
	}
	return out
}

type hdSpan struct {
	start, end int
	tag, body  string
}

// heredocs finds heredocs the way stripHeredocs does and reports their spans.
func findHeredocs(cmd string) []hdSpan {
	var out []hdSpan
	pos := 0
	for pos < len(cmd) {
		loc := heredocHead.FindStringSubmatchIndex(cmd[pos:])
		if loc == nil {
			break
		}
		start, hend := pos+loc[0], pos+loc[1]
		q1, tag, q3 := cmd[pos+loc[2]:pos+loc[3]], cmd[pos+loc[4]:pos+loc[5]], cmd[pos+loc[6]:pos+loc[7]]
		if q1 != q3 {
			pos = hend
			continue
		}
		bodyEnd, termEnd := len(cmd), len(cmd)
		for ls := hend; ls <= len(cmd); {
			le := strings.IndexByte(cmd[ls:], '\n')
			var line string
			if le < 0 {
				line, le = cmd[ls:], len(cmd)
			} else {
				line, le = cmd[ls:ls+le], ls+le
			}
			if strings.TrimSpace(line) == tag {
				bodyEnd, termEnd = ls, le
				break
			}
			if le >= len(cmd) {
				break
			}
			ls = le + 1
		}
		out = append(out, hdSpan{start: start, end: termEnd, tag: tag, body: cmd[hend:bodyEnd]})
		pos = termEnd
	}
	return out
}

func hasPrefixAny(s string, ps []string) bool {
	for _, p := range ps {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// pathGuard returns "" or the reason a command touches a protected path.
func (e *engine) pathGuard(cmd, cwd string) string {
	home := expandUser("~")
	for _, h := range findHeredocs(cmd) {
		ls := strings.LastIndexByte(cmd[:h.start], '\n') + 1
		first := cmd[ls:h.end]
		if i := strings.IndexByte(first, '\n'); i >= 0 {
			first = first[:i]
		}
		if interpHD.MatchString(first) && len(e.protectedHits(h.body, cwd, false)) > 0 {
			return "a script (" + h.tag + ") names a protected path"
		}
	}
	bodyFree, _ := stripHeredocs(cmd)
	cur := cwd
	for _, pipe := range splitTop(bodyFree) {
		whole := strings.Join(pipe, " | ")
		safe := (e.anySafe(whole) || namesOnlyGrep(whole)) && !leakTee.MatchString(whole)
		for _, st := range pipe {
			w := cmdWord(st)
			if m := cdStage.FindStringSubmatch(st); m != nil {
				text, real := e.realOf(strings.Trim(m[1], `'"`), cur, home)
				if e.protectedMatch(text+"/") || e.protectedMatch(real+"/") {
					return "cd into a protected path (later commands would read it by a relative path)"
				}
				if fi, err := os.Stat(real); err == nil && fi.IsDir() {
					cur = real
				}
				continue
			}
			stNQ := excludeFlag.ReplaceAllString(st, "")
			hits := e.protectedHits(stNQ, cur, envCopiers[w])
			if w == "" && len(hits) > 0 && varAssign.MatchString(st) {
				return "a variable holds a protected path (" + hits[0] + ")"
			}
			if len(hits) == 0 {
				continue
			}
			firstArg := ""
			if interpWords[w] {
				for _, t := range shlexSplit(st)[1:] {
					if !strings.HasPrefix(t, "-") {
						firstArg = t
						break
					}
				}
			}
			if e.houseCmd[w] || w == "." || w == "source" {
				continue
			}
			if interpWords[w] && firstArg != "" {
				_, rp := e.realOf(firstArg, cur, home)
				if hasPrefixAny(rp, e.houseRoots) {
					if fi, err := os.Stat(rp); err == nil && fi.Mode().IsRegular() && !dashCArg.MatchString(st) {
						continue
					}
				}
			}
			if w == "find" && !findExec.MatchString(st) && !xargsPipe.MatchString(whole) {
				continue
			}
			if copiers[w] {
				return w + " on a protected path (" + hits[0] + ") copies or runs its content"
			}
			if readersNamesOnly[w] {
				if safe {
					continue
				}
				return w + " on a protected path (" + hits[0] + ") without a names-only sink"
			}
			if w == "find" {
				return "find with -exec/-delete/xargs on a protected path (" + hits[0] + ")"
			}
			if pathOnly[w] {
				continue
			}
			if safe && display[w] {
				continue
			}
			if w == "" {
				w = "command"
			}
			return w + " touches a protected path (" + hits[0] + ")"
		}
	}
	return ""
}
