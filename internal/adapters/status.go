package adapters

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// Status is what `ai-hooks status` reports for one harness and one scope.
type Status struct {
	Harness     string `json:"harness"`
	Scope       string `json:"scope"` // "user" or "project"
	Config      string `json:"config"`
	Installed   bool   `json:"installed"`
	Bin         string `json:"bin,omitempty"`           // the ai-hooks binary the config runs
	BinOK       bool   `json:"bin_ok"`                  // that binary exists and is executable
	AgentOnPath string `json:"agent_on_path,omitempty"` // the harness's own command, if found on PATH
	Guard       bool   `json:"guard"`
	Redacts     bool   `json:"redacts"`
	Verified    bool   `json:"verified"`
	Outdated    bool   `json:"outdated,omitempty"` // wired by an older version that only saw Bash: run install again
}

// agentCommands are the commands that show a harness is installed on this machine.
var agentCommands = map[string][]string{
	"claude":   {"claude"},
	"kimi":     {"kimi", "kimi-code"},
	"opencode": {"opencode"},
	"pi":       {"pi"},
	"codex":    {"codex"},
	"cursor":   {"cursor-agent", "cursor"},
	"gemini":   {"gemini"},
	"copilot":  {"copilot"},
	"windsurf": {"windsurf"},
	"devin":    {"devin"},
}

var ownFileBin = regexp.MustCompile(`(?m)^const BIN = ("(?:[^"\\]|\\.)*")`)

// Statuses checks every harness at user level and, when project is true, in
// the current directory too. It only reads files.
func Statuses(project bool) []Status {
	var out []Status
	for _, h := range Harnesses {
		agent := ""
		for _, c := range agentCommands[h.Name] {
			if p, err := exec.LookPath(c); err == nil {
				agent = p
				break
			}
		}
		scopes := []bool{false}
		if project {
			scopes = append(scopes, true)
		}
		for _, proj := range scopes {
			path, err := configPath(h.Name, proj)
			if err != nil {
				continue
			}
			s := Status{Harness: h.Name, Scope: "user", Config: path, AgentOnPath: agent,
				Guard: h.Pre, Redacts: h.Post, Verified: h.Status == "verified"}
			if proj {
				s.Scope = "project"
			}
			s.Installed, s.Bin = installedIn(h.Name, path)
			if s.Installed {
				s.BinOK = binRuns(s.Bin)
				s.Outdated = !seesEveryTool(h, path)
			}
			out = append(out, s)
		}
	}
	return out
}

// installedIn reports whether the config at path runs ai-hooks for the
// harness, and which binary it runs.
func installedIn(harness, path string) (bool, string) {
	b, ok, _ := readIfExists(path)
	if !ok {
		return false, ""
	}
	if bytes.HasPrefix(b, []byte("// ai-hooks ")) { // opencode, pi: a file that is entirely ours
		if !isOurFile(b) {
			return false, ""
		}
		if m := ownFileBin.FindSubmatch(b); m != nil {
			var bin string
			if json.Unmarshal(m[1], &bin) == nil {
				return true, bin
			}
		}
		return true, ""
	}
	// every other format (JSON settings, the Kimi TOML block) holds the hook command as text
	suffix := " hook " + harness
	for _, line := range strings.Split(string(b), "\n") {
		i := strings.Index(line, suffix)
		if i < 0 {
			continue
		}
		cmd := unquoteConfigValue(line[:i+len(suffix)])
		if isOurs(cmd, harness) {
			return true, shellUnword(strings.TrimSuffix(strings.TrimSpace(cmd), suffix))
		}
	}
	return false, ""
}

// unquoteConfigValue takes `  "command": "ai-hooks hook claude` (a JSON or
// TOML line cut right after the hook command) and returns the command.
func unquoteConfigValue(s string) string {
	if i := strings.LastIndex(s, `": "`); i >= 0 {
		s = s[i+4:]
	} else if i := strings.LastIndex(s, `= "`); i >= 0 {
		s = s[i+3:]
	}
	s = strings.ReplaceAll(s, `\"`, `"`)
	s = strings.ReplaceAll(s, `\\`, `\`)
	return s
}

// shellUnword undoes shellWord.
func shellUnword(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], `'\''`, `'`)
	}
	return s
}

func binRuns(bin string) bool {
	if bin == "" {
		return false
	}
	p := bin
	if !strings.ContainsRune(bin, filepath.Separator) {
		var err error
		if p, err = exec.LookPath(bin); err != nil {
			return false
		}
	}
	st, err := os.Stat(p)
	return err == nil && !st.IsDir() && st.Mode().Perm()&0o111 != 0
}
