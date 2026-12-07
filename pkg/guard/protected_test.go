package guard

import (
	"os"
	"path/filepath"
	"testing"
)

func vaultChecker(t *testing.T, root string) *Checker {
	t.Helper()
	c, err := NewChecker("/dev/null", &Config{
		ProtectedPaths: []ProtectedPath{
			{Match: `(?:^|/)vault(?:/|$)`},
			{Match: `(?:^|/)\.ssh/[^/]+$`, Unless: `(?:^|/)\.ssh/(?:config$|known_hosts|[^/]*\.pub$)`},
		},
		ProtectedCopyOnly:        []string{`(?:^|/)[\w.-]*\.env(?:\.[\w-]+)?$`},
		ProtectedTrustedCommands: []string{"vault-tool"},
		ProtectedTrustedRoots:    []string{root + "/tools/"},
		NotSecretFiles:           []string{`registry\.ya?ml$`},
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestProtectedPaths(t *testing.T) {
	root := t.TempDir()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(root, "vault"), 0o700))
	must(os.MkdirAll(filepath.Join(root, "tools"), 0o700))
	must(os.WriteFile(filepath.Join(root, "vault", "a"), []byte("x"), 0o600))
	must(os.WriteFile(filepath.Join(root, "tools", "ok.py"), []byte("x"), 0o700))
	must(os.Symlink(filepath.Join(root, "vault"), filepath.Join(root, "alias")))
	// The trusted root is given through a symlink, as /var is on macOS:
	// a script under it must still count as trusted.
	link := filepath.Join(t.TempDir(), "rootlink")
	must(os.Symlink(root, link))
	c := vaultChecker(t, link)
	if r := c.Check("python3 "+root+"/tools/ok.py vault/a", Options{Cwd: root, StructuralOnly: true, NoOverride: true}); r.Blocked {
		t.Errorf("trusted root given through a symlink must still trust its scripts: %s", r.Detail)
	}
	c = vaultChecker(t, root)
	deny := []string{
		"cat vault/a",
		"cp vault/a /tmp/x >/dev/null", // a safe sink does not excuse a copy
		"cat alias/a",                  // by real path
		"ln -s " + root + "/vault /tmp/al",
		"find vault/ -type f -exec cat {} +",
		"find vault/ | xargs cat",
		"python3 -c \"print(open('vault/a').read())\"",
		"python3 - <<'X'\nprint(open('vault/a').read())\nX",
		"cd vault && cat a",
		"F=vault/a; cat $F",
		"base64 ~/.ssh/id_ed25519",
		"cp app.env /tmp/leak",
		"cut -d= -f1 vault/a | tee /dev/stderr",
		"cat 'vault/a'",
		"cd " + root + " && cd vault && cat a",
	}
	allow := []string{
		"ls -la vault",
		"stat vault/a",
		"wc -l vault/a",
		"cut -d= -f1 vault/a",
		"chmod 600 vault/a",
		"git commit -m 'docs mention vault/ as text'",
		"cat ~/.ssh/config",
		"vault-tool --stdin x",
		"python3 " + root + "/tools/ok.py vault/a",
		"find vault/ -maxdepth 1 -type f",
		"cat vault/registry.yaml | wc -l",
		"cp .env.example /tmp/x",
		"echo hello",
	}
	opts := Options{Cwd: root, StructuralOnly: true, NoOverride: true}
	for _, cmd := range deny {
		if r := c.Check(cmd, opts); !r.Blocked {
			t.Errorf("must block: %q", cmd)
		}
	}
	for _, cmd := range allow {
		if r := c.Check(cmd, opts); r.Blocked {
			t.Errorf("must allow: %q (%s: %s)", cmd, r.Rule, r.Detail)
		}
	}
	// without a cwd the rule stays off (it cannot resolve paths)
	if r := c.Check("cat vault/a", Options{StructuralOnly: true}); r.Blocked {
		t.Errorf("protected-path must be off without a cwd")
	}
}

func TestAliasToSecretFile(t *testing.T) {
	root := t.TempDir()
	_ = os.WriteFile(filepath.Join(root, "real.env"), []byte("A=1"), 0o600)
	_ = os.Symlink(filepath.Join(root, "real.env"), filepath.Join(root, "link.txt"))
	_ = os.WriteFile(filepath.Join(root, "plain.txt"), []byte("hi"), 0o600)
	c, _ := NewChecker("/dev/null", nil)
	if r := c.Check("cat link.txt", Options{Cwd: root}); !r.Blocked {
		t.Errorf("an alias to a secrets file must be blocked when the cwd is known")
	}
	if r := c.Check("cat plain.txt", Options{Cwd: root}); r.Blocked {
		t.Errorf("plain file must pass")
	}
}

func TestStrictReadsCommentsAndUnicodeSpaces(t *testing.T) {
	c, _ := NewChecker("/dev/null", nil)
	for _, cmd := range []string{"# cat .env", "cat .env", "env # trailing note", "echo $DB_PASS # fine"} {
		def := c.Check(cmd, Options{StructuralOnly: true})
		str := c.Check(cmd, Options{StructuralOnly: true, Strict: true})
		if def.Blocked && !str.Blocked {
			t.Errorf("strict must never be looser than default: %q", cmd)
		}
	}
	if r := c.Check("# cat .env", Options{StructuralOnly: true, Strict: true}); !r.Blocked {
		t.Errorf("strict must scan comment text")
	}
	if r := c.Check("cat .env", Options{StructuralOnly: true, Strict: true}); !r.Blocked {
		t.Errorf("strict must read a no-break space as a space")
	}
	if r := c.Check("# cat .env", Options{StructuralOnly: true}); r.Blocked {
		t.Errorf("default must keep ignoring comments")
	}
}

func TestSedNamesOnlyNeedsSameDelimiter(t *testing.T) {
	c, _ := NewChecker("/dev/null", nil)
	if r := c.Check(`env | sed 's/=.*/=X/'`, Options{StructuralOnly: true}); r.Blocked {
		t.Errorf("names-only sed is a safe sink")
	}
	if r := c.Check(`env | sed 's/=.*@/=@/'`, Options{StructuralOnly: true}); !r.Blocked {
		t.Errorf("a sed that keeps part of the value is not a safe sink")
	}
}

func TestIncludeGlobIsAFilterNotAFile(t *testing.T) {
	c, _ := NewChecker("/dev/null", nil)
	o := Options{StructuralOnly: true}
	for _, cmd := range []string{`grep -rn FOO --include=*.env* .`, `grep -rn FOO --include="*.env" src/`} {
		if r := c.Check(cmd, o); r.Blocked {
			t.Errorf("a --include glob is a filter: %q (%s)", cmd, r.Detail)
		}
	}
	for _, cmd := range []string{`grep -rn FOO --include=.env .`, `grep -rn FOO .env*`} {
		if r := c.Check(cmd, o); !r.Blocked {
			t.Errorf("must still block: %q", cmd)
		}
	}
}
