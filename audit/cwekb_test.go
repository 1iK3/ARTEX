package audit

import "testing"

func TestCWEKnowledgeFor(t *testing.T) {
	knowledge, ok := CWEKnowledgeFor(" CWE-22 ")
	if !ok {
		t.Fatal("CWE-22 knowledge missing")
	}
	if knowledge.NameCN != "路径穿越" || knowledge.ImpactCN != "任意文件读取/写入" || knowledge.FixCN == "" {
		t.Fatalf("CWE-22 knowledge = %+v", knowledge)
	}
	if _, ok := CWEKnowledgeFor("cwe-1321"); !ok {
		t.Fatal("lowercase cwe-1321 not normalized")
	}
	if _, ok := CWEKnowledgeFor("CWE-999999"); ok {
		t.Fatal("unknown CWE must not resolve")
	}
	if _, ok := CWEKnowledgeFor(""); ok {
		t.Fatal("empty CWE must not resolve")
	}
	for _, cwe := range []string{"CWE-78", "CWE-89", "CWE-918", "CWE-502", "CWE-79", "CWE-611", "CWE-434", "CWE-347", "CWE-940", "CWE-416", "CWE-444"} {
		knowledge, ok := CWEKnowledgeFor(cwe)
		if !ok || knowledge.NameCN == "" || knowledge.ImpactCN == "" || knowledge.FixCN == "" {
			t.Fatalf("%s knowledge incomplete: %+v ok=%v", cwe, knowledge, ok)
		}
	}
}

func TestSeverityCVSS(t *testing.T) {
	cases := map[string]string{
		"CRITICAL": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"HIGH":     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
		"Medium":   "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
		"LOW":      "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",
		"INFO":     "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N",
	}
	for severity, want := range cases {
		if got := SeverityCVSS(severity); got != want {
			t.Fatalf("SeverityCVSS(%q) = %q, want %q", severity, got, want)
		}
	}
	if got := SeverityCVSS("unknown"); got != DefaultCVSS {
		t.Fatalf("unknown severity = %q, want default", got)
	}
}
