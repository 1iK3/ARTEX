package audit

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestSourceKindForLanguage(t *testing.T) {
	cases := map[string]sourceLanguageKind{
		"java":       sourceLangCStyle,
		"javascript": sourceLangCStyle,
		"typescript": sourceLangCStyle,
		"go":         sourceLangCStyle,
		"cpp":        sourceLangCStyle,
		"c++":        sourceLangCStyle,
		"csharp":     sourceLangCStyle,
		"rust":       sourceLangCStyle,
		"php":        sourceLangCStyle,
		"python":     sourceLangHash,
		"ruby":       sourceLangHash,
		"shell":      sourceLangNone,
		"unknown":    sourceLangNone,
		"":           sourceLangNone,
	}
	for language, want := range cases {
		if got := sourceKindForLanguage(language); got != want {
			t.Errorf("sourceKindForLanguage(%q) = %d, want %d", language, got, want)
		}
	}
}

func TestMaskCStyleLineComment(t *testing.T) {
	m := newSourceMasker("java")
	in := "stmt.executeQuery(q); // executeQuery in a comment"
	out := m.mask(in)
	if len(out) != len(in) {
		t.Fatalf("length changed: %d -> %d", len(in), len(out))
	}
	if !strings.HasPrefix(out, "stmt.executeQuery(q); ") {
		t.Fatalf("code prefix lost: %q", out)
	}
	if n := strings.Count(out, "executeQuery"); n != 1 {
		t.Fatalf("executeQuery count = %d, want 1 (comment must be blanked)", n)
	}
}

func TestMaskCStyleBlockCommentSameLine(t *testing.T) {
	m := newSourceMasker("java")
	in := "/* executeQuery */ stmt.executeQuery(q);"
	out := m.mask(in)
	want := strings.Repeat(" ", 19) + "stmt.executeQuery(q);"
	if out != want {
		t.Fatalf("masked = %q, want %q", out, want)
	}
}

func TestMaskCStyleBlockCommentAcrossLines(t *testing.T) {
	m := newSourceMasker("java")
	first := m.mask("/* comment starts here")
	second := m.mask("   still commented; executeQuery(fake);")
	third := m.mask("*/ stmt.executeQuery(q);")
	if first != strings.Repeat(" ", 22) {
		t.Fatalf("first = %q", first)
	}
	if second != strings.Repeat(" ", 39) {
		t.Fatalf("second = %q", second)
	}
	if third != "   stmt.executeQuery(q);" {
		t.Fatalf("third = %q", third)
	}
}

func TestMaskCStyleStringAndChar(t *testing.T) {
	m := newSourceMasker("go")
	in := `x := "executeQuery(fake);" + "ok"; y := 'a'; z := ` + "`exec fake`" + `; stmt.executeQuery(q);`
	out := m.mask(in)
	if len(out) != len(in) {
		t.Fatalf("length changed: %d -> %d", len(in), len(out))
	}
	if !strings.HasSuffix(out, "; stmt.executeQuery(q);") {
		t.Fatalf("real call lost: %q", out)
	}
	if n := strings.Count(out, "executeQuery"); n != 1 {
		t.Fatalf("executeQuery count = %d, want 1", n)
	}
}

func TestMaskCStyleEscapedQuote(t *testing.T) {
	m := newSourceMasker("javascript")
	in := `const s = "a\"b"; child_process.exec(cmd);`
	out := m.mask(in)
	if !strings.HasSuffix(out, "; child_process.exec(cmd);") {
		t.Fatalf("real call lost: %q", out)
	}
	if n := strings.Count(out, "exec"); n != 1 {
		t.Fatalf("exec count = %d, want 1", n)
	}
}

func TestMaskPythonHashComment(t *testing.T) {
	m := newSourceMasker("python")
	in := "result = eval(user_input)  # eval is also here"
	out := m.mask(in)
	if !strings.HasPrefix(out, "result = eval(user_input)  ") {
		t.Fatalf("code prefix lost: %q", out)
	}
	if n := strings.Count(out, "eval"); n != 1 {
		t.Fatalf("eval count = %d, want 1", n)
	}
}

func TestMaskPythonTripleQuotedSameLine(t *testing.T) {
	m := newSourceMasker("python")
	first := m.mask(`s = """eval(user_input)"""`)
	second := m.mask("result = eval(user_input)")
	if strings.Contains(first, "eval") {
		t.Fatalf("triple-quoted string not blanked: %q", first)
	}
	if !strings.Contains(second, "eval") {
		t.Fatalf("real call lost: %q", second)
	}
}

func TestMaskPythonUnterminatedString(t *testing.T) {
	m := newSourceMasker("python")
	in := `result = "unterminated eval(user_input)`
	out := m.mask(in)
	if len(out) != len(in) {
		t.Fatalf("length changed: %d -> %d", len(in), len(out))
	}
	if strings.Contains(out, "eval") {
		t.Fatalf("unterminated string not blanked: %q", out)
	}
}

func TestMaskURLInString(t *testing.T) {
	m := newSourceMasker("python")
	first := m.mask(`url = "http://example.com/exec"`)
	if strings.Contains(first, "exec") || strings.Contains(first, "http") {
		t.Fatalf("URL string not blanked: %q", first)
	}
}

func TestMaskNoneLanguagePassthrough(t *testing.T) {
	m := newSourceMasker("shell")
	in := "curl http://x # comment with exec"
	if out := m.mask(in); out != in {
		t.Fatalf("shell must pass through unchanged, got %q", out)
	}
}

func TestMaskPreservesOffsets(t *testing.T) {
	m := newSourceMasker("java")
	in := "/* pad */ ab.cd(e);"
	out := m.mask(in)
	for i := len("/* pad */ "); i < len(in); i++ {
		if in[i] != out[i] {
			t.Fatalf("offset %d changed: %q -> %q", i, in, out)
		}
	}
}

// End-to-end: comment/string noise must not produce prescan sites.
func TestPrescanIgnoresCommentAndStringNoise(t *testing.T) {
	root := t.TempDir()
	writeAuditTestFile(t, filepath.Join(root, "A.java"), `package demo;
class A {
  // stmt.executeQuery(q);
  /* stmt.executeQuery(q2); */
  String s = "stmt.executeQuery(q3);";
  void q() throws Exception { stmt.executeQuery(q4); }
}
`)
	profile, err := ProfileSource(root, PrescanLimits{})
	if err != nil {
		t.Fatalf("ProfileSource: %v", err)
	}
	result, err := Prescan(root, profile, prescanPlan(Java, "CWE-89"), mustLoadRegistry(t), PrescanLimits{})
	if err != nil {
		t.Fatalf("Prescan: %v", err)
	}
	if len(result.Sites) != 1 {
		t.Fatalf("sites = %+v, want exactly the real call", result.Sites)
	}
	site := result.Sites[0]
	if site.Line != 6 || site.Symbol != "executeQuery" {
		t.Fatalf("site = %+v, want line 6 executeQuery", site)
	}
}

// End-to-end: Python builtin open() is kept as a CWE-22 sink site, and the
// send_file registry extension is visible on call lines. The import line is
// a declaration and must not produce a site.
func TestPrescanPythonBareOpenKept(t *testing.T) {
	root := t.TempDir()
	writeAuditTestFile(t, filepath.Join(root, "app.py"), `from flask import send_file
with open("/uploads/" + name, "rb") as f:
    return send_file(f)
`)
	profile, err := ProfileSource(root, PrescanLimits{})
	if err != nil {
		t.Fatalf("ProfileSource: %v", err)
	}
	result, err := Prescan(root, profile, prescanPlan(Python, "CWE-22"), mustLoadRegistry(t), PrescanLimits{})
	if err != nil {
		t.Fatalf("Prescan: %v", err)
	}
	if len(result.Sites) != 2 {
		t.Fatalf("sites = %+v, want open@2 and send_file@3 (import line must be filtered)", result.Sites)
	}
	byLine := map[int]string{}
	for _, site := range result.Sites {
		byLine[site.Line] = site.Symbol
	}
	if byLine[2] != "open" {
		t.Fatalf("line 2 symbol = %q, want open (builtin exception)", byLine[2])
	}
	if byLine[3] != "send_file" {
		t.Fatalf("line 3 symbol = %q, want send_file (registry extension)", byLine[3])
	}
}
