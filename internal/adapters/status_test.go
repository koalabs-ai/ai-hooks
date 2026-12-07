package adapters

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStatusesFindsWhatInstallWroteForEveryHarness(t *testing.T) {
	d := t.TempDir()
	t.Setenv("HOME", d)
	t.Setenv("PATH", d) // no agent on PATH
	for _, k := range []string{"PI_CODING_AGENT_DIR", "CODEX_HOME", "KIMI_CODE_HOME"} {
		t.Setenv(k, "")
	}
	bin := filepath.Join(d, "bin dir", "ai-hooks")
	os.MkdirAll(filepath.Dir(bin), 0o755)
	os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755)
	for _, h := range Harnesses {
		if _, err := Install(InstallOptions{Harness: h.Name, Bin: bin}); err != nil {
			t.Fatalf("%s: %v", h.Name, err)
		}
	}
	for _, s := range Statuses(false) {
		if !s.Installed || s.Bin != bin || !s.BinOK {
			t.Errorf("%s: installed=%v bin=%q ok=%v", s.Harness, s.Installed, s.Bin, s.BinOK)
		}
	}
	os.Remove(bin)
	for _, s := range Statuses(false) {
		if !s.Installed || s.BinOK {
			t.Errorf("%s: a missing binary must show as installed but not ok", s.Harness)
		}
	}
	for _, h := range Harnesses {
		if _, err := Install(InstallOptions{Harness: h.Name, Bin: bin, Remove: true}); err != nil {
			t.Fatalf("%s: %v", h.Name, err)
		}
	}
	for _, s := range Statuses(false) {
		if s.Installed {
			t.Errorf("%s: still installed after uninstall", s.Harness)
		}
	}
}
