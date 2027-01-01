package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/koalabs-ai/ai-hooks/internal/adapters"
)

// cmdStatus shows which agents on this machine are wired to ai-hooks.
// Exit 1 when an agent found on PATH is not wired, or a hook points at a
// binary that is gone; 0 otherwise.
func cmdStatus(args []string) int {
	asJSON, project, all := false, false, false
	for _, a := range args {
		switch a {
		case "--json":
			asJSON = true
		case "--project":
			project = true
		case "--all":
			all = true
		default:
			fmt.Fprintln(os.Stderr, "usage: ai-hooks status [--project] [--all] [--json]")
			return 2
		}
	}
	st := adapters.Statuses(project)
	gaps := 0
	wiredSomewhere := map[string]bool{}
	for _, s := range st {
		if s.Installed {
			wiredSomewhere[s.Harness] = true
		}
	}
	for _, s := range st {
		if (s.Installed && (!s.BinOK || s.Outdated)) || (s.Scope == "user" && s.AgentOnPath != "" && !wiredSomewhere[s.Harness]) {
			gaps++
		}
	}
	if asJSON {
		b, _ := json.MarshalIndent(st, "", "  ")
		fmt.Println(string(b))
		if gaps > 0 {
			return 1
		}
		return 0
	}
	home, _ := os.UserHomeDir()
	short := func(p string) string {
		if home != "" && strings.HasPrefix(p, home+string(os.PathSeparator)) {
			return "~" + p[len(home):]
		}
		return p
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "AGENT\tSCOPE\tSTATE\tCONFIG")
	shown := 0
	for _, s := range st {
		var state string
		switch {
		case s.Installed && !s.BinOK:
			state = fmt.Sprintf("BROKEN: runs %q, which is missing; run: ai-hooks install %s", s.Bin, s.Harness)
		case s.Outdated:
			state = "PARTLY PROTECTED: set up by an older version, some tools are not covered; run: ai-hooks install " + s.Harness
		case s.Installed:
			state = "protected: " + covers(s)
		case s.Scope == "user" && s.AgentOnPath != "" && !wiredSomewhere[s.Harness]:
			state = "NOT PROTECTED: run: ai-hooks install " + s.Harness
		case all:
			if s.AgentOnPath == "" {
				state = "-"
			} else {
				state = "not wired here"
			}
		default:
			continue
		}
		shown++
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", s.Harness, s.Scope, state, short(s.Config))
	}
	w.Flush()
	if shown == 0 {
		fmt.Println("no supported agent found on PATH and no ai-hooks config found; --all lists every harness")
	}
	if gaps > 0 {
		fmt.Printf("\n%d gap(s). Restart an agent after installing so it reads the new config.\n", gaps)
		return 1
	}
	return 0
}

func covers(s adapters.Status) string {
	c := "guard"
	if s.Redacts {
		c += " + redaction"
		if s.Harness == "pi" || s.Harness == "claude" || s.Harness == "gemini" || s.Harness == "codex" {
			c += " (every tool)"
		}
	}
	if s.Harness == "codex" {
		c += "; only once trusted in codex (/hooks)"
	}
	if !s.Verified {
		c += ", from vendor docs (not run)"
	}
	return c
}
