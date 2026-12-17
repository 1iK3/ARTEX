package db

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBuiltinSkillVisibilityCoversVendoredSkills(t *testing.T) {
	intentionallyHidden := map[string]bool{
		"playwright-cli": true,
		"scopesentry":    true,
	}
	entries, err := os.ReadDir(filepath.Join("..", "skills"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if _, statErr := os.Stat(filepath.Join("..", "skills", entry.Name(), "SKILL.md")); statErr != nil {
			continue
		}
		if intentionallyHidden[entry.Name()] {
			if _, ok := builtinSkillVisibility[entry.Name()]; ok {
				t.Fatalf("skill %s should stay hidden until explicitly enabled", entry.Name())
			}
			continue
		}
		agents, ok := builtinSkillVisibility[entry.Name()]
		if !ok || len(agents) == 0 {
			t.Fatalf("skill %s has no default agent visibility", entry.Name())
		}
	}
}

func TestBuiltinSkillVisibilityMatchesStages(t *testing.T) {
	contains := func(agents []string, agent string) bool {
		for _, value := range agents {
			if value == agent {
				return true
			}
		}
		return false
	}
	for _, tc := range []struct {
		skill string
		agent string
		want  bool
	}{
		{"ctf-super-hub", "planner", true},
		{"progressive-web-clue-chain", "planner", true},
		{"web-command-injection", "worker", true},
		{"ctf-web", "worker", true},
		{"ctf-writeup", "pentest", true},
		{"pentest-report-generator", "pentest", true},
		{"web-command-injection", "planner", false},
		{"ctf-writeup", "worker", false},
		{"playwright-cli", "pentest", false},
	} {
		got := contains(builtinSkillVisibility[tc.skill], tc.agent)
		if got != tc.want {
			t.Fatalf("%s visible to %s = %v, want %v", tc.skill, tc.agent, got, tc.want)
		}
	}
}
