package bench

import (
	"math"
	"testing"
)

func TestNormalizePath(t *testing.T) {
	cases := []struct {
		p, target, want string
	}{
		{"src/main/java/Rce.java", "", "src/main/java/Rce.java"},
		{`src\main\java\Rce.java`, "", "src/main/java/Rce.java"},
		{"src/main/java/Rce.java:42", "", "src/main/java/Rce.java"},
		{"src/main/java/Rce.java:43-45", "", "src/main/java/Rce.java"},
		{"src/main/java/Rce.java:267,286", "", "src/main/java/Rce.java"},
		{"/opt/repo/src/main/java/Rce.java", "/opt/repo", "src/main/java/Rce.java"},
		{"/opt/repo", "/opt/repo", ""},
		{" /opt/repo/src/main/java/Rce.java ", "/opt/repo", "src/main/java/Rce.java"},
	}
	for _, c := range cases {
		if got := NormalizePath(c.p, c.target); got != c.want {
			t.Errorf("NormalizePath(%q, %q) = %q, want %q", c.p, c.target, got, c.want)
		}
	}
}

func TestFileMatches(t *testing.T) {
	cases := []struct {
		finding, expected, target string
		want                      bool
	}{
		{"src/main/java/org/joychou/controller/Rce.java", "src/main/java/org/joychou/controller/Rce.java", "", true},
		{"Rce.java", "src/main/java/org/joychou/controller/Rce.java", "", true},
		{"org/joychou/controller/Rce.java", "src/main/java/org/joychou/controller/Rce.java", "", true},
		// 段级后缀：不得把 "ce.java" 子串误判成 "Rce.java"
		{"ce.java", "src/main/java/org/joychou/controller/Rce.java", "", false},
		{"Rce.js", "src/main/java/org/joychou/controller/Rce.java", "", false},
		{"other/Rce.java", "src/main/java/org/joychou/controller/Rce.java", "", false},
		{"", "src/main/java/Rce.java", "", false},
		{"X.java", "", "", false},
	}
	for _, c := range cases {
		if got := FileMatches(c.finding, c.expected, c.target); got != c.want {
			t.Errorf("FileMatches(%q, %q, %q) = %v, want %v", c.finding, c.expected, c.target, got, c.want)
		}
	}
}

func TestCWEMatches(t *testing.T) {
	expected := ExpectedFinding{CWE: "CWE-347", CWEAliases: []string{"CWE-798", "CWE-327"}}
	if !CWEMatches("cwe-347", expected) {
		t.Error("exact match (case-insensitive) must hold")
	}
	if !CWEMatches("CWE-798", expected) {
		t.Error("alias match must hold")
	}
	if CWEMatches("CWE-89", expected) {
		t.Error("unrelated CWE must not match")
	}
	if CWEMatches("", expected) {
		t.Error("empty finding CWE must not match")
	}
}

func TestScoreFindings(t *testing.T) {
	expected := []ExpectedFinding{
		{File: "src/main/java/Rce.java", CWE: "CWE-78", Title: "命令注入"},
		{File: "src/main/java/SQLI.java", CWE: "CWE-89", Title: "SQL 注入"},
		{File: "src/main/java/XXE.java", CWE: "CWE-611", Title: "XXE"},
	}
	findings := []FindingLike{
		{File: "Rce.java", CWEID: "CWE-78", Title: "命令执行"},
		{File: "Rce.java", CWEID: "CWE-78", Title: "命令执行(另一实例)"}, // 同一期望点可被多次命中
		{File: "SQLI.java", CWEID: "CWE-89", Title: "SQL"},
		{File: "Wrong.java", CWEID: "CWE-79", Title: "误报"},
	}
	result := ScoreFindings(findings, expected, "")
	if result.TP != 2 || result.FP != 1 || result.FN != 1 {
		t.Fatalf("tp/fp/fn = %d/%d/%d, want 2/1/1", result.TP, result.FP, result.FN)
	}
	if len(result.Matched) != 3 {
		t.Fatalf("matched = %d, want 3", len(result.Matched))
	}
	if result.Missed[0].File != "src/main/java/XXE.java" {
		t.Fatalf("missed = %+v, want XXE", result.Missed)
	}
	if result.Unmatched[0].File != "Wrong.java" {
		t.Fatalf("unmatched = %+v, want Wrong.java", result.Unmatched)
	}
	if math.Abs(result.Precision-0.75) > 1e-9 || math.Abs(result.Recall-2.0/3.0) > 1e-9 {
		t.Fatalf("precision/recall = %v/%v", result.Precision, result.Recall)
	}
	// 空输入不除零
	empty := ScoreFindings(nil, nil, "")
	if empty.Precision != 0 || empty.Recall != 0 || empty.F1 != 0 {
		t.Fatalf("empty score = %+v", empty)
	}
}

func TestLoadGroundTruth(t *testing.T) {
	for _, name := range []string{"java-sec-code.json", "fastjson-1.2.83.json"} {
		truth, err := LoadGroundTruth(DataDir() + "/" + name)
		if err != nil {
			t.Fatalf("load %s: %v", name, err)
		}
		if truth.Name == "" || len(truth.Expected) == 0 {
			t.Fatalf("%s: empty ground truth %+v", name, truth)
		}
		for _, expected := range truth.Expected {
			if expected.File == "" || expected.CWE == "" {
				t.Fatalf("%s: incomplete expected point %+v", name, expected)
			}
		}
	}
}
