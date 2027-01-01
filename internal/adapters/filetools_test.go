package adapters

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/koalabs-ai/ai-hooks/pkg/redact"
)

const fakeKey = "AKIA" + "Q7RTZ2MXNB4KLPWD"

func payload(event, tool, cwd string, extra map[string]any) string {
	m := map[string]any{"hook_event_name": event, "tool_name": tool, "cwd": cwd}
	for k, v := range extra {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func TestClaudeFileToolsDoNotOpenSecretsFiles(t *testing.T) {
	for name, c := range map[string]struct {
		tool  string
		input map[string]any
		deny  bool
	}{
		"read env":          {"Read", map[string]any{"file_path": "/srv/app/.env"}, true},
		"read template":     {"Read", map[string]any{"file_path": "/srv/app/.env.example"}, false},
		"read source":       {"Read", map[string]any{"file_path": "/srv/app/main.go"}, false},
		"grep content":      {"Grep", map[string]any{"path": "/srv/app/.env", "pattern": ".", "output_mode": "content"}, true},
		"grep glob":         {"Grep", map[string]any{"glob": ".env*", "pattern": ".", "output_mode": "content"}, true},
		"grep names only":   {"Grep", map[string]any{"path": "/srv/app/.env", "pattern": "X", "output_mode": "files_with_matches"}, false},
		"grep a source dir": {"Grep", map[string]any{"path": "/srv/app/src", "glob": "*.go", "pattern": "X", "output_mode": "content"}, false},
	} {
		out := run(t, "claude", payload("PreToolUse", c.tool, "/srv/app", map[string]any{"tool_input": c.input}))
		if got := strings.Contains(out, `"permissionDecision":"deny"`); got != c.deny {
			t.Errorf("%s: deny=%v, want %v (%s)", name, got, c.deny, out)
		}
	}
}

func TestMaskedValueIsNotWrittenBack(t *testing.T) {
	d := t.TempDir()
	conf := filepath.Join(d, "conf.ini")
	os.WriteFile(conf, []byte("region=eu\naccess="+fakeKey+"\n"), 0o600)
	mark := markerRe.FindString(redact.Redact("access="+fakeKey+"\n", nil))
	if mark == "" {
		t.Fatal("no marker")
	}
	doc := filepath.Join(d, "doc.txt")
	os.WriteFile(doc, []byte("output looks like "+mark+"\n"), 0o600)
	nb := filepath.Join(d, "n.ipynb")
	cell, _ := json.Marshal(map[string]any{"cells": []any{map[string]any{"cell_type": "code", "source": []any{"k = \"" + fakeKey + "\"\n"}}}})
	os.WriteFile(nb, cell, 0o600)
	for name, c := range map[string]struct {
		tool  string
		input map[string]any
		deny  bool
	}{
		"write whole file":        {"Write", map[string]any{"file_path": conf, "content": "region=us\naccess=" + mark + "\n"}, true},
		"edit, relative path":     {"Edit", map[string]any{"file_path": "conf.ini", "old_string": "region=eu\naccess=" + mark, "new_string": "region=us\naccess=" + mark}, true},
		"multiedit":               {"MultiEdit", map[string]any{"file_path": conf, "edits": []any{map[string]any{"old_string": "x", "new_string": mark}}}, true},
		"notebook":                {"NotebookEdit", map[string]any{"notebook_path": nb, "new_source": "k = \"" + mark + "\"\nprint(1)"}, true},
		"edit another line":       {"Edit", map[string]any{"file_path": conf, "old_string": "region=eu", "new_string": "region=us"}, false},
		"file holds it literally": {"Edit", map[string]any{"file_path": doc, "old_string": "looks like " + mark, "new_string": "is " + mark}, false},
		"new file":                {"Write", map[string]any{"file_path": filepath.Join(d, "new.md"), "content": mark}, false},
		"marker of nothing here":  {"Write", map[string]any{"file_path": conf, "content": "<REDACTED:aws-access-key:00000000>"}, false},
	} {
		out := run(t, "claude", payload("PreToolUse", c.tool, d, map[string]any{"tool_input": c.input}))
		if got := strings.Contains(out, "masked-write"); got != c.deny {
			t.Errorf("%s: deny=%v, want %v (%s)", name, got, c.deny, out)
		}
		if strings.Contains(out, fakeKey) {
			t.Errorf("%s: the reason leaks the value", name)
		}
	}
}

func TestClaudePostCoversEveryToolAndLeavesMediaAlone(t *testing.T) {
	for tool, resp := range map[string]any{
		"Read":         map[string]any{"type": "text", "file": map[string]any{"filePath": "/a", "content": "k " + fakeKey, "numLines": 1}},
		"Edit":         map[string]any{"filePath": "/a", "originalFile": "k " + fakeKey, "structuredPatch": []any{map[string]any{"oldStart": 1, "lines": []any{" k " + fakeKey}}}},
		"WebFetch":     map[string]any{"result": "k " + fakeKey, "code": 200},
		"mcp__db__row": []any{map[string]any{"type": "text", "text": "k " + fakeKey}},
	} {
		out := run(t, "claude", payload("PostToolUse", tool, "/", map[string]any{"tool_response": resp}))
		if !strings.Contains(out, "updatedToolOutput") || strings.Contains(out, fakeKey) {
			t.Errorf("%s: %s", tool, out)
		}
	}
	img := map[string]any{"type": "image", "file": map[string]any{"base64": "iVBORw0KGgoAAAAN/" + fakeKey + "/AAAAAA==", "type": "image/png"}}
	if out := run(t, "claude", payload("PostToolUse", "Read", "/", map[string]any{"tool_response": img})); out != "" {
		t.Errorf("an image must arrive intact: %s", out)
	}
}

func TestFailedToolWithASecretWarns(t *testing.T) {
	out := run(t, "claude", payload("PostToolUseFailure", "Bash", "/", map[string]any{"error": "Exit code 1\n" + fakeKey}))
	if !strings.Contains(out, "additionalContext") || !strings.Contains(out, "rotate") || strings.Contains(out, fakeKey) {
		t.Errorf("got %s", out)
	}
	if out := run(t, "claude", payload("PostToolUseFailure", "Bash", "/", map[string]any{"error": "Exit code 1\nno such file"})); out != "" {
		t.Errorf("nothing secret, nothing to say: %s", out)
	}
}

func TestInstallUpgradesAnOlderClaudeSetup(t *testing.T) {
	d := t.TempDir()
	t.Setenv("HOME", d)
	p := filepath.Join(d, ".claude", "settings.json")
	os.MkdirAll(filepath.Dir(p), 0o755)
	old := `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/x/ai-hooks hook claude"}]}],"PostToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/x/ai-hooks hook claude"}]}]}}`
	os.WriteFile(p, []byte(old), 0o600)
	state := func() Status {
		for _, s := range Statuses(false) {
			if s.Harness == "claude" {
				return s
			}
		}
		return Status{}
	}
	if s := state(); !s.Installed || !s.Outdated {
		t.Errorf("the old setup must show as outdated: %+v", s)
	}
	if _, err := Install(InstallOptions{Harness: "claude", Bin: "/x/ai-hooks"}); err != nil {
		t.Fatal(err)
	}
	if s := state(); !s.Installed || s.Outdated {
		t.Errorf("still outdated after install: %+v", s)
	}
	if s := read(t, p); strings.Count(s, "hook claude") != 3 || strings.Contains(s, `"matcher": "Bash"`) {
		t.Errorf("old entries must be replaced:\n%s", s)
	}
}

func TestGeminiAndCodexMaskOutput(t *testing.T) {
	g := run(t, "gemini", payload("AfterTool", "read_file", "/", map[string]any{"tool_response": map[string]any{"llmContent": []any{map[string]any{"text": "k " + fakeKey}}, "returnDisplay": "x"}}))
	if !strings.Contains(g, `"decision":"deny"`) || !strings.Contains(g, "REDACTED") || strings.Contains(g, fakeKey) {
		t.Errorf("gemini: %s", g)
	}
	c := run(t, "codex", payload("PostToolUse", "Bash", "/", map[string]any{"tool_response": "k " + fakeKey}))
	if !strings.Contains(c, `"decision":"block"`) || !strings.Contains(c, "REDACTED") || strings.Contains(c, fakeKey) {
		t.Errorf("codex: %s", c)
	}
	for _, h := range []string{"gemini", "codex"} {
		if out := run(t, h, payload("AfterTool", "x", "/", map[string]any{"tool_response": "nothing"})); out != "" {
			t.Errorf("%s: %s", h, out)
		}
	}
}

func TestGeminiAndCodexFileTools(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "conf.ini"), []byte("a=1\naccess="+fakeKey+"\n"), 0o600)
	mark := markerRe.FindString(redact.Redact("access="+fakeKey+"\n", nil))
	for name, c := range map[string]struct {
		harness, event, tool string
		input                map[string]any
		want                 string
	}{
		"gemini read":      {"gemini", "BeforeTool", "read_file", map[string]any{"file_path": ".env"}, "read-secret-file"},
		"gemini read many": {"gemini", "BeforeTool", "read_many_files", map[string]any{"include": []any{"a.go", ".env"}}, "read-secret-file"},
		"gemini write":     {"gemini", "BeforeTool", "write_file", map[string]any{"file_path": "conf.ini", "content": "access=" + mark}, "masked-write"},
		"gemini read ok":   {"gemini", "BeforeTool", "read_file", map[string]any{"file_path": "a.go"}, ""},
		"codex patch":      {"codex", "PreToolUse", "apply_patch", map[string]any{"command": "*** Begin Patch\n*** Update File: conf.ini\n@@\n-a=1\n+access=" + mark + "\n*** End Patch"}, "masked-write"},
		"codex patch ok":   {"codex", "PreToolUse", "apply_patch", map[string]any{"command": "*** Begin Patch\n*** Update File: conf.ini\n@@\n-a=1\n+run: cat .env\n*** End Patch"}, ""},
	} {
		out := run(t, c.harness, payload(c.event, c.tool, d, map[string]any{"tool_input": c.input}))
		if c.want == "" && out != "" || !strings.Contains(out, c.want) {
			t.Errorf("%s: want %q, got %s", name, c.want, out)
		}
	}
}

func TestOnlyBinaryPayloadsSkipTheRedactor(t *testing.T) {
	for name, resp := range map[string]any{
		"document": map[string]any{"type": "document", "title": "t", "text": "k " + fakeKey},
		"text":     map[string]any{"mimeType": "text/plain", "data": "k " + fakeKey},
		"flag":     map[string]any{"base64": false, "text": "k " + fakeKey},
		"bare":     map[string]any{"data": fakeKey},
		"bare png": map[string]any{"data": fakeKey, "mimeType": "image/png"},
		"blob":     map[string]any{"blob": fakeKey},
		"tail":     map[string]any{"type": "image", "data": "iVBORw0KGgoAAAANSUhEUg==" + strings.Repeat("A", 8192) + " " + fakeKey},
		"caption":  map[string]any{"type": "image", "mimeType": "image/png", "data": "iVBORw0KGgoAAAANSUhEUg==", "alt": "k " + fakeKey},
	} {
		out := run(t, "claude", payload("PostToolUse", "mcp__a__b", "/", map[string]any{"tool_response": resp}))
		if !strings.Contains(out, "REDACTED") || strings.Contains(out, fakeKey) {
			t.Errorf("%s: %s", name, out)
		}
	}
}

func TestNumbersAndOtherFieldsSurvive(t *testing.T) {
	p := `{"hook_event_name":"PostToolUse","tool_name":"mcp__a__b","tool_response":{"id":9007199254740993,"text":"k ` + fakeKey + `","rows":["a","b"]}}`
	for _, h := range []string{"claude", "codex", "gemini"} {
		out := run(t, h, p)
		if !strings.Contains(out, "9007199254740993") || !strings.Contains(out, "rows") || strings.Contains(out, fakeKey) {
			t.Errorf("%s: %s", h, out)
		}
	}
}

func TestSearchToolsAndPatches(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "conf.ini"), []byte("a=1\naccess="+fakeKey+"\n"), 0o600)
	mark := markerRe.FindString(redact.Redact("access="+fakeKey+"\n", nil))
	grep := func(glob string) map[string]any {
		return map[string]any{"glob": glob, "pattern": ".", "output_mode": "content"}
	}
	for name, c := range map[string]struct {
		harness, event, tool string
		input                map[string]any
		want                 string
	}{
		"glob":               {"claude", "PreToolUse", "Grep", grep(".e*"), "read-secret-file"},
		"glob in any folder": {"claude", "PreToolUse", "Grep", grep("**/.env"), "read-secret-file"},
		"glob with braces":   {"claude", "PreToolUse", "Grep", grep("*.{env,yml}"), "read-secret-file"},
		"glob that excludes": {"claude", "PreToolUse", "Grep", grep("!.env"), ""},
		"glob of sources":    {"claude", "PreToolUse", "Grep", grep("*.{ts,tsx}"), ""},
		"gemini search":      {"gemini", "BeforeTool", "grep_search", map[string]any{"pattern": ".", "include": ".env"}, "read-secret-file"},
		"gemini search ok":   {"gemini", "BeforeTool", "grep_search", map[string]any{"pattern": ".", "include": "*.go"}, ""},
		"patch add file":     {"codex", "PreToolUse", "apply_patch", map[string]any{"command": "*** Begin Patch\n*** Add File: conf.ini\n+access=" + mark + "\n*** End Patch"}, "masked-write"},
		"patch, other file":  {"codex", "PreToolUse", "apply_patch", map[string]any{"command": "*** Begin Patch\n*** Update File: conf.ini\n@@\n-a=1\n+a=2\n*** Add File: README.txt\n+like " + mark + "\n*** End Patch"}, ""},
	} {
		out := run(t, c.harness, payload(c.event, c.tool, d, map[string]any{"tool_input": c.input}))
		if c.want == "" && out != "" || !strings.Contains(out, c.want) {
			t.Errorf("%s: want %q, got %s", name, c.want, out)
		}
	}
}

func TestCovers(t *testing.T) {
	for _, c := range []struct {
		have, want string
		ok         bool
	}{{".*", "Bash|Read", true}, {"Read|Bash|Edit", "Bash|Read", true}, {"Bash", "Bash|Read", false}, {"Bash", "*", false}} {
		if covers(c.have, c.want) != c.ok {
			t.Errorf("%+v", c)
		}
	}
}

func TestLargeFieldsDoNotHideASmallOne(t *testing.T) {
	big := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("an ordinary line of text\n", 32000)))
	small := base64.StdEncoding.EncodeToString([]byte("id " + fakeKey + " end"))
	for i := 0; i < 8; i++ {
		out := run(t, "claude", payload("PostToolUse", "mcp__a__b", "/", map[string]any{"tool_response": map[string]any{"a": big, "b": big, "c": small}}))
		if !strings.Contains(out, "base64-secret") || strings.Contains(out, small) {
			t.Fatalf("run %d: the small field was not looked into", i)
		}
	}
}
