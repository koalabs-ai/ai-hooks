// Package adapters maps each harness's hook protocol onto the guard and the redactor.
package adapters

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/koalabs-ai/ai-hooks/pkg/guard"
	"github.com/koalabs-ai/ai-hooks/pkg/redact"
)

// Harness describes one supported integration.
type Harness struct {
	Name   string
	Pre    bool   // can block a command before it runs
	Post   bool   // can rewrite output after it ran
	Status string // "verified" (run for real here) or "docs" (implemented from the vendor's docs, not run)
}

// Harnesses lists the names accepted by `ai-hooks hook <harness>` and `ai-hooks install <harness>`.
var Harnesses = []Harness{
	{"claude", true, true, "verified"},
	{"kimi", true, false, "verified"},
	{"opencode", true, true, "verified"},
	{"pi", true, true, "verified"},
	{"codex", true, true, "verified"},
	{"cursor", true, false, "docs"},
	{"gemini", true, true, "verified"},
	{"copilot", true, true, "docs"},
	{"windsurf", true, false, "docs"},
	{"devin", true, false, "docs"},
}

func known(name string) (Harness, bool) {
	for _, h := range Harnesses {
		if h.Name == name {
			return h, true
		}
	}
	return Harness{}, false
}

// event is the harness-neutral view of one hook payload.
type event struct {
	post     bool
	failed   bool // the tool failed: its error text is in response
	tool     string
	input    map[string]any
	cwd      string
	cmd      string
	response json.RawMessage // PostToolUse: the tool's output, in the harness's own shape
}

func strField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

// decode keeps numbers as they are written: a 64-bit id must survive the trip.
func decode(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	return d.Decode(v)
}

func parse(raw []byte) (event, bool) {
	var m map[string]any
	if decode(raw, &m) != nil {
		return event{}, false
	}
	var ev event
	name := strings.ToLower(strField(m, "hook_event_name", "event", "agent_action_name", "hookEventName"))
	ev.post = strings.Contains(name, "post") || strings.Contains(name, "after")
	ev.failed = ev.post && strings.Contains(name, "failure")
	ev.tool = strField(m, "tool_name")
	ev.cwd = strField(m, "cwd")
	// the command, wherever this harness keeps it
	if ti, ok := m["tool_input"].(map[string]any); ok {
		ev.input = ti
		ev.cmd = strField(ti, "command", "cmd")
	}
	if ev.cmd == "" {
		ev.cmd = strField(m, "command")
	}
	if ev.cmd == "" {
		if ti, ok := m["tool_info"].(map[string]any); ok {
			ev.cmd = strField(ti, "command_line", "command")
		}
	}
	if ev.cmd == "" {
		switch ta := m["toolArgs"].(type) {
		case string:
			var a map[string]any
			if json.Unmarshal([]byte(ta), &a) == nil {
				ev.cmd = strField(a, "command")
			}
		case map[string]any:
			ev.cmd = strField(ta, "command")
		}
	}
	for _, k := range []string{"tool_response", "tool_result", "toolResult", "output"} {
		if v, ok := m[k]; ok && v != nil {
			b, _ := json.Marshal(v)
			ev.response = b
			break
		}
	}
	if s := strField(m, "error"); ev.failed && s != "" {
		ev.response, _ = json.Marshal(s)
	}
	return ev, true
}

// Run handles one hook invocation: payload on in, decision on out/errw.
// Returns the process exit code. It never fails closed: a payload it cannot
// read is allowed.
func Run(harness string, in io.Reader, out, errw io.Writer) int {
	h, ok := known(harness)
	if !ok {
		fmt.Fprintf(errw, "ai-hooks: unknown harness %q\n", harness)
		return 1
	}
	raw, _ := io.ReadAll(io.LimitReader(in, 64<<20))
	ev, ok := parse(raw)
	if !ok {
		return 0
	}
	if ev.post {
		return post(h, ev, out)
	}
	return pre(h, ev, out, errw)
}

func pre(h Harness, ev event, out, errw io.Writer) int {
	if kind, ok := fileTools[h.Name][ev.tool]; ok {
		ev.tool = kind
		if reason := preFileTool(ev); reason != "" {
			return deny(h, reason, out, errw)
		}
		return 0
	}
	if ev.cmd == "" {
		return 0
	}
	r := guard.Check(ev.cmd)
	if r.Overridden != "" {
		LogOverride(ev.cmd, r)
	}
	if !r.Blocked {
		return 0
	}
	return deny(h, "ai-hooks ["+r.Rule+"]: "+r.Message(), out, errw)
}

// deny refuses the call in the harness's own format.
func deny(h Harness, reason string, out, errw io.Writer) int {
	switch h.Name {
	case "claude", "kimi", "codex":
		return emit(out, map[string]any{"hookSpecificOutput": map[string]any{
			"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": reason}})
	case "cursor":
		return emit(out, map[string]any{"permission": "deny", "user_message": reason, "agent_message": reason})
	case "gemini":
		return emit(out, map[string]any{"decision": "deny", "reason": reason})
	case "copilot":
		return emit(out, map[string]any{"permissionDecision": "deny", "permissionDecisionReason": reason})
	default: // windsurf, devin: exit 2 with the reason on stderr
		fmt.Fprintln(errw, reason)
		return 2
	}
}

func emit(out io.Writer, v any) int {
	b, _ := json.Marshal(v)
	fmt.Fprintln(out, string(b))
	return 0
}

// post replaces the tool output the model will see with a redacted copy.
func post(h Harness, ev event, out io.Writer) int {
	if !h.Post || len(ev.response) == 0 {
		return 0
	}
	var v any
	if decode(ev.response, &v) != nil {
		return 0
	}
	known := redact.LoadKnown()
	total := 0
	budget := redact.B64Budget
	v = walk(v, known, &total, &budget)
	if total == 0 {
		return 0
	}
	if ev.failed { // Claude Code lets no hook rewrite the output of a failed tool: say so, so the key gets rotated
		if h.Name != "claude" {
			return 0
		}
		return emit(out, map[string]any{"hookSpecificOutput": map[string]any{"hookEventName": "PostToolUseFailure", "additionalContext": failedNote}})
	}
	switch h.Name {
	case "claude":
		return emit(out, map[string]any{"hookSpecificOutput": map[string]any{
			"hookEventName": "PostToolUse", "updatedToolOutput": v}})
	case "copilot":
		text := flatten(v)
		return emit(out, map[string]any{"modifiedResult": map[string]any{"resultType": "success", "textResultForLlm": text}})
	case "codex":
		// Codex has no output-rewrite field; a "block" decision replaces the result with the reason text.
		return emit(out, map[string]any{"decision": "block", "reason": flatten(v)})
	case "gemini":
		// Gemini CLI: "deny" after the tool ran hides its output and sends the reason in its place.
		if m, ok := v.(map[string]any); ok && m["llmContent"] != nil {
			v = m["llmContent"]
		}
		return emit(out, map[string]any{"decision": "deny", "reason": maskedNote + flatten(v)})
	}
	return 0
}

// onlyText: nothing is lost when only the text fields of a result are kept.
func onlyText(m map[string]any) bool {
	for k := range m {
		switch k {
		case "stdout", "stderr", "textResultForLlm", "output", "text", "type", "interrupted", "isImage", "resultType":
		default:
			return false
		}
	}
	return true
}

func flatten(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any: // content parts
		var parts []string
		for _, x := range t {
			parts = append(parts, flatten(x))
		}
		return strings.Join(parts, "\n")
	case map[string]any:
		var parts []string
		for _, k := range []string{"stdout", "stderr", "textResultForLlm", "output", "text"} {
			if s, ok := t[k].(string); ok && s != "" {
				parts = append(parts, s)
			}
		}
		if len(parts) > 0 && onlyText(t) {
			return strings.Join(parts, "\n")
		}
	}
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.Encode(v)
	return strings.TrimSpace(b.String())
}

// shortFirst orders the fields so that the base64 budget is spent the same way
// every time, and on the small fields before the large ones.
func shortFirst(m map[string]any) []string {
	size := func(k string) int { s, _ := m[k].(string); return len(s) }
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if a, b := size(keys[i]), size(keys[j]); a != b {
			return a < b
		}
		return keys[i] < keys[j]
	})
	return keys
}

func walk(v any, known map[string]string, total, budget *int) any {
	switch t := v.(type) {
	case string:
		s, c := redact.RedactBudget(t, known, budget)
		for _, n := range c {
			*total += n
		}
		return s
	case []any:
		for i := range t {
			t[i] = walk(t[i], known, total, budget)
		}
	case map[string]any:
		for _, k := range shortFirst(t) {
			if isMedia(t, k) {
				continue
			}
			t[k] = walk(t[k], known, total, budget)
		}
	}
	return v
}

// LogPath is where overrides are recorded.
func LogPath() string {
	if p := os.Getenv("AI_HOOKS_LOG"); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	base := os.Getenv("XDG_STATE_HOME")
	if base == "" {
		base = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(base, "ai-hooks", "overrides.log")
}

// LogOverride records that an override comment let a blocked command run.
// The command is stored redacted and truncated.
func LogOverride(cmd string, r guard.Result) {
	p := LogPath()
	if p == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	c := redact.Redact(cmd, nil)
	if len(c) > 300 {
		c = c[:300] + "..."
	}
	b, _ := json.Marshal(map[string]string{
		"ts": time.Now().UTC().Format(time.RFC3339), "rule": r.Rule, "override": r.Overridden,
		"command": strings.ReplaceAll(c, "\n", "\\n")})
	f.Write(append(b, '\n'))
}
