package adapters

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/koalabs-ai/ai-hooks/pkg/guard"
	"github.com/koalabs-ai/ai-hooks/pkg/redact"
)

// fileTools maps each harness's own file tools to the kind of check they need.
var fileTools = map[string]map[string]string{
	"claude": {"Read": "Read", "Grep": "Grep", "Edit": "Edit", "MultiEdit": "Edit", "Write": "Edit", "NotebookEdit": "Edit"},
	"gemini": {"read_file": "Read", "read_many_files": "Read", "grep_search": "Search", "search_file_content": "Search", "replace": "Edit", "write_file": "Edit"},
	"codex":  {"apply_patch": "Patch"},
}

// maskedNote goes before a masked result in Gemini CLI, which reports it as a blocked tool.
const maskedNote = "The tool ran. ai-hooks masked the secrets in its output, which follows:\n"

// The harness's own file tools. Their output is redacted like any other, which
// needs two checks before they run: a secrets file is not opened at all (a weak
// password has no shape to redact), and a masked value is not written back over
// the real one.

const failedNote = "ai-hooks: the output of this failed command contains something shaped like a secret, and Claude Code does not let a hook mask the output of a failed command. Do not repeat the value. Tell the user which command printed it so they can rotate it."

// preFileTool returns the reason to refuse a file tool call, or "".
func preFileTool(ev event) string {
	refuse := func(r guard.Result) string {
		if !r.Blocked {
			return ""
		}
		return "ai-hooks [" + r.Rule + "]: " + r.Message()
	}
	switch ev.tool {
	case "Read":
		paths := []string{strField(ev.input, "file_path", "absolute_path", "path")}
		for _, k := range []string{"paths", "include"} { // read_many_files
			l, _ := ev.input[k].([]any)
			for _, p := range l {
				s, _ := p.(string)
				paths = append(paths, s)
			}
		}
		for _, p := range paths {
			if r := refuse(guard.CheckFile(p, ev.cwd)); r != "" {
				return r
			}
		}
	case "Grep", "Search":
		if ev.tool == "Grep" && strField(ev.input, "output_mode") != "content" { // the other modes print names and counts
			return ""
		}
		if r := refuse(guard.CheckFile(strField(ev.input, "path", "dir_path"), ev.cwd)); r != "" {
			return r
		}
		return refuse(guard.CheckGlob(strField(ev.input, "glob", "include", "include_pattern"), ev.cwd))
	case "Edit":
		return maskedWrite(ev)
	case "Patch": // one patch can change several files
		at := patchFile.FindAllStringSubmatchIndex(ev.cmd, -1)
		for i, m := range at {
			end := len(ev.cmd)
			if i+1 < len(at) {
				end = at[i+1][0]
			}
			ev.input = map[string]any{"file_path": strings.TrimSpace(ev.cmd[m[2]:m[3]]), "content": ev.cmd[m[1]:end]}
			if r := maskedWrite(ev); r != "" {
				return r
			}
		}
	}
	return ""
}

var markerRe = regexp.MustCompile(`<REDACTED:[^:>\s]+:[0-9a-f]{8}>`)

var patchFile = regexp.MustCompile(`(?m)^\*\*\* (?:Update|Add) File: (.+)$`)

const maxMaskedFile = 32 << 20

// maskedWrite refuses an edit that carries a marker standing for a real value of
// the file being changed: the agent saw the file masked and would write the mask
// over the secret. A marker the file holds literally (documentation, tests) and
// a marker that belongs to another file pass.
func maskedWrite(ev event) string {
	var texts []string
	add := func(m map[string]any) {
		for _, k := range []string{"old_string", "new_string", "content", "new_source"} {
			if s, ok := m[k].(string); ok {
				texts = append(texts, s)
			}
		}
	}
	add(ev.input)
	if edits, ok := ev.input["edits"].([]any); ok {
		for _, e := range edits {
			if m, ok := e.(map[string]any); ok {
				add(m)
			}
		}
	}
	marks := markerRe.FindAllString(strings.Join(texts, "\n"), -1)
	path := strField(ev.input, "file_path", "notebook_path")
	if len(marks) == 0 || path == "" {
		return ""
	}
	full := path
	if !filepath.IsAbs(full) {
		full = filepath.Join(ev.cwd, full)
	}
	f, err := os.Open(full)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxMaskedFile))
	if err != nil {
		return ""
	}
	raw := string(b)
	masked := redact.Redact(raw, redact.LoadKnown())
	if strings.HasSuffix(path, ".ipynb") { // a cell's text is escaped inside the notebook; the markers are not affected
		var v any
		if json.Unmarshal(b, &v) == nil {
			n, budget := 0, redact.B64Budget
			s, _ := json.Marshal(walk(v, redact.LoadKnown(), &n, &budget))
			masked += string(s)
			masked = strings.NewReplacer(`\u003c`, "<", `\u003e`, ">").Replace(masked)
		}
	}
	for _, m := range marks {
		if !strings.Contains(raw, m) && strings.Contains(masked, m) {
			return "ai-hooks [masked-write]: " + m + " is how ai-hooks shows a secret that " + path + " really holds; writing it would destroy the real value. " +
				"Leave that line out of the edit (edit the lines around it, or use `sed -i` on the other lines)."
		}
	}
	return ""
}

// isMedia: field k of m holds an image, a PDF, audio or an archive as base64,
// which must arrive intact. It goes by the first bytes of the data, not by what
// the tool says it is: a key in a field called "data" is still a key.
func isMedia(m map[string]any, k string) bool {
	if k != "base64" && k != "data" && k != "blob" {
		return false
	}
	s, _ := m[k].(string)
	if len(s) < 16 {
		return false
	}
	head, err := base64.StdEncoding.DecodeString(s[:16])
	if err != nil {
		return false
	}
	known := string(head[4:8]) == "ftyp" // mp4, heic, avif
	for _, magic := range []string{"\x89PNG\r\n", "\xff\xd8\xff", "GIF8", "%PDF-", "RIFF", "OggS", "ID3", "fLaC", "PK\x03\x04", "\x1f\x8b", "II*\x00", "MM\x00*"} {
		known = known || strings.HasPrefix(string(head), magic)
	}
	if !known {
		return false
	}
	for i := 0; i < len(s); i++ { // all of it, so nothing can follow the image
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=' || c == '\n' || c == '\r') {
			return false
		}
	}
	return true
}

// seesEveryTool: the config holds every hook this version installs for the
// harness. Versions before 0.3 wrote the Bash hooks only.
func seesEveryTool(h Harness, path string) bool {
	top, wrap, specs := specsFor(h, "ai-hooks")
	b, ok, _ := readIfExists(path)
	if !ok || len(specs) == 0 {
		return true
	}
	doc := map[string]any{}
	if json.Unmarshal(b, &doc) != nil {
		return true // cannot tell: do not raise a gap
	}
	if wrap {
		doc, _ = doc[top].(map[string]any)
	}
	for _, sp := range specs {
		found := false
		list, _ := doc[sp.event].([]any)
		for _, g := range list {
			gm, _ := g.(map[string]any)
			if gm == nil {
				continue
			}
			m, _ := gm["matcher"].(string)
			if _, hit, _ := stripOurs(gm, h.Name); hit && covers(m, sp.matcher) {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// covers: matcher have sees every tool that want names.
func covers(have, want string) bool {
	if have == want || have == "" || have == "*" || have == ".*" {
		return true
	}
	names := map[string]bool{}
	for _, n := range strings.Split(have, "|") {
		names[n] = true
	}
	for _, n := range strings.Split(want, "|") {
		if !names[n] {
			return false
		}
	}
	return true
}
