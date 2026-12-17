package server

import (
	"path/filepath"
	"testing"

	"github.com/Autumn-27/norma/skill"
)

func TestVendoredSecuritySkillsLoad(t *testing.T) {
	registry, err := skill.LoadDir(filepath.Join("..", "skills"))
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]skill.Skill{}
	for _, loaded := range registry.List() {
		byName[loaded.Name] = loaded
	}
	for _, name := range []string{
		"brainstorming",
		"ctf-super-hub",
		"ctf-web",
		"ctf-pwn",
		"ctf-reverse",
		"progressive-web-clue-chain",
		"security-agent-landscape",
		"security-agent-patterns",
		"web-sqli",
		"api-bola",
		"pentest-priv-escalation",
	} {
		loaded, ok := byName[name]
		if !ok {
			t.Fatalf("skill %s not loaded", name)
		}
		if loaded.Description == "" {
			t.Fatalf("skill %s has empty description", name)
		}
	}
}
