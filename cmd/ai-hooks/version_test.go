package main

import "testing"

func TestResolveVersion(t *testing.T) {
	for _, c := range []struct{ ld, mod, want string }{
		{"0.2.0-dev", "v0.2.0", "0.2.0"},                                         // go install ...@v0.2.0
		{"0.2.0-dev", "v0.2.1", "0.2.1"},                                         // go install ...@latest after a patch tag
		{"0.2.0-dev", "(devel)", "0.2.0-dev"},                                    // go build outside a VCS checkout
		{"0.2.0-dev", "v0.1.1-0.20261207060507-5d49650c5808+dirty", "0.2.0-dev"}, // local build in a checkout
		{"0.2.0-dev", "", "0.2.0-dev"},
		{"0.2.0", "v0.1.0", "0.2.0"}, // release archive: -ldflags wins
	} {
		if got := resolveVersion(c.ld, c.mod); got != c.want {
			t.Errorf("resolveVersion(%q, %q) = %q, want %q", c.ld, c.mod, got, c.want)
		}
	}
}
