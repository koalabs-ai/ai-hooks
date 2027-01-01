package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheckFile(t *testing.T) {
	c, err := NewChecker("", nil)
	if err != nil {
		t.Fatal(err)
	}
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, ".env"), []byte("A=1\n"), 0o600)
	if err := os.Symlink(filepath.Join(d, ".env"), filepath.Join(d, "settings.txt")); err != nil {
		t.Skip(err)
	}
	for _, f := range []string{".env", d + "/.env", "/srv/my app/.env.production", "/home/u/.aws/credentials", "/home/u/it's/.env", "settings.txt", "/srv/.env/production", "/srv/Copy of id_rsa"} {
		r := c.CheckFile(f, d)
		if !r.Blocked || r.Rule != "read-secret-file" || !strings.Contains(r.Message(), "ai-hooks redact") {
			t.Errorf("%s must be blocked: %+v", f, r)
		}
	}
	for _, f := range []string{"", "main.go", ".env.example", "src/config.env.ts", "docs/env.md", ".env.schema", ".env.defaults", "venv/.env/lib/x.txt", ".env/lib/x.txt", "docker inspect.txt", "/srv/environment.yml"} {
		if r := c.CheckFile(f, d); r.Blocked {
			t.Errorf("%s must pass: %+v", f, r)
		}
	}
	off, _ := NewChecker("", &Config{Disable: []string{"read-secret-file"}})
	if off.CheckFile(".env", d).Blocked {
		t.Error("disable must turn the rule off")
	}
	if !off.Check("cat .env", Options{}).Blocked {
		t.Error("disabling the file rule must not touch the command rule")
	}
}

func TestGlobThatExpandsToASecretsFile(t *testing.T) {
	c, _ := NewChecker("", nil)
	for _, cmd := range []string{"cat .e*", "cat .en?", "cat ./.[e]nv", "head -5 app/.e*", "cat .*", "cat ~/.ssh/id_*", "cat .np*", `cat $HOME/.e*`, `cat "$HOME"/.e*`, "cat .[!.]*", "cat .e{nv,x}", "cat .git-cred*", "cat ~/.kube/conf*", "grep -n foo .e*", "jq . .docker/config.js*", "ssh h 'cat .e*'", "cat -e .e*", "grep -efoo .e*", "grep -e foo .e*", "grep --regexp=foo .e*", "sed --expression=p .e*", "perl -pe1 .e*"} {
		if !c.Check(cmd, Options{}).Blocked {
			t.Errorf("must be blocked: %s", cmd)
		}
	}
	for _, cmd := range []string{"cat *", "cat *.md", "cat .eslint*", "ls .e*", "cat .e* | ai-hooks redact", "grep 'x.*' a.txt", "sed 's/.*//' a.txt",
		"cat ~/.ssh/*.pub", "cat ~/.ssh/id_*.pub", "grep -rn foo src/*", "rg --glob '.e*' foo", "cat .github/*", "wc -l .e*", "grep -n .* README.md", "rg --glob .e* foo", "cat a.json | jq .*", "grep -e .* a.txt", "cat src/{a,b}.go", "cat conf*"} {
		if r := c.Check(cmd, Options{}); r.Blocked {
			t.Errorf("must pass: %s (%s: %s)", cmd, r.Rule, r.Detail)
		}
	}
}

func TestEveryGlobNameIsASecretsFile(t *testing.T) {
	c, _ := NewChecker("", nil)
	for _, n := range secretNames {
		p := "~/" + n
		if strings.HasPrefix(n, "id_") {
			p = "~/.ssh/" + n
		} else if n == "credentials" {
			p = "~/.aws/credentials"
		}
		if !c.Check("cat "+p, Options{}).Blocked {
			t.Errorf("%s is in secretNames but `cat %s` passes", n, p)
		}
	}
}

func TestBracesStayCheap(t *testing.T) {
	c, _ := NewChecker("", nil)
	start := time.Now()
	c.Check("cat {"+strings.Repeat(",", 80000)+"}"+strings.Repeat("z", 80000), Options{})
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %v", d)
	}
}
