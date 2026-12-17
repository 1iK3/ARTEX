package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestSeedReporterSecuritySkillsBindsStage(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer pg.Close()

	s := &Server{m: &Manager{pg: pg}}
	reporter, err := pg.GetAgentByKey("reporter")
	if err != nil {
		t.Fatal(err)
	}
	if reporter == nil {
		reporter, err = pg.CreateAgent("reporter", "报告撰写", "测试报告阶段 Skill 绑定")
		if err != nil {
			t.Fatal(err)
		}
	}

	s.seedReporterSecuritySkills()
	names, err := pg.AgentSkillNames(reporter.ID)
	if err != nil {
		t.Fatal(err)
	}
	visible := make(map[string]bool, len(names))
	for _, name := range names {
		visible[name] = true
	}
	for _, name := range []string{"pentest-report-generator", "ctf-writeup"} {
		if !visible[name] {
			t.Fatalf("reporter skill %s not visible; names=%v", name, names)
		}
	}
}
