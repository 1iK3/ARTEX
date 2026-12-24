package server

// M6-2: unit tests for source-derived replay entries.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/audit"
	"github.com/Autumn-27/artex/db"
)

func deriveFixture(t *testing.T, dir, name, src string) *db.DBFinding {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	return &db.DBFinding{ID: 1, CWEID: "CWE-22", CodePath: name, CodeLine: 10, Verification: "candidate"}
}

func deriveCfg(dir string) *audit.Config {
	return &audit.Config{LocalPath: filepath.ToSlash(dir)}
}

func TestDeriveDynamicVerifyEntryCookie(t *testing.T) {
	dir := t.TempDir()
	src := `package x;
@WebServlet("/pathtraver-00/BenchmarkTest00065")
public class BenchmarkTest00065 extends HttpServlet {
  public void doPost(HttpServletRequest request, HttpServletResponse response) {
    Cookie cookie = request.getCookies()[0];
    if (cookie.getName().equals("BenchmarkTest00065")) {
      String bar = cookie.getValue();
      File f = new File(bar);
    }
  }
}
`
	finding := deriveFixture(t, dir, "BenchmarkTest00065.java", src)
	entry, note, ok := deriveDynamicVerifyEntry(finding, deriveCfg(dir))
	if !ok {
		t.Fatalf("derivation failed")
	}
	if entry.Method != "POST" || entry.Path != "/pathtraver-00/BenchmarkTest00065" || entry.TaintPosition != "cookie:BenchmarkTest00065" {
		t.Errorf("entry = %+v", entry)
	}
	if note == "" {
		t.Errorf("note empty")
	}
}

func TestDeriveDynamicVerifyEntryHeader(t *testing.T) {
	dir := t.TempDir()
	src := `package x;
@GetMapping("/pathtraver-01/BenchmarkTest01034")
public class BenchmarkTest01034 {
  public void doPost(HttpServletRequest request, HttpServletResponse response) {
    String bar = request.getHeader("BenchmarkTest01034");
  }
}
`
	finding := deriveFixture(t, dir, "BenchmarkTest01034.java", src)
	entry, _, ok := deriveDynamicVerifyEntry(finding, deriveCfg(dir))
	if !ok {
		t.Fatalf("derivation failed")
	}
	// doPost present → POST even though the route came from @GetMapping.
	if entry.Method != "POST" || entry.Path != "/pathtraver-01/BenchmarkTest01034" || entry.TaintPosition != "header:BenchmarkTest01034" {
		t.Errorf("entry = %+v", entry)
	}
}

func TestDeriveDynamicVerifyEntryParam(t *testing.T) {
	dir := t.TempDir()
	src := `package x;
@WebServlet("/pathtraver-00/BenchmarkTest01953")
public class BenchmarkTest01953 extends HttpServlet {
  public void doGet(HttpServletRequest request, HttpServletResponse response) {
    String param = request.getParameter("vector");
  }
}
`
	finding := deriveFixture(t, dir, "BenchmarkTest01953.java", src)
	entry, _, ok := deriveDynamicVerifyEntry(finding, deriveCfg(dir))
	if !ok {
		t.Fatalf("derivation failed")
	}
	if entry.Method != "GET" || entry.TaintPosition != "query" || entry.QueryParam != "vector" {
		t.Errorf("entry = %+v", entry)
	}
}

func TestDeriveDynamicVerifyEntryNegative(t *testing.T) {
	dir := t.TempDir()
	// No route annotation → not derivable.
	finding := deriveFixture(t, dir, "Util.java", `package x; class Util { void f() {} }`)
	if _, _, ok := deriveDynamicVerifyEntry(finding, deriveCfg(dir)); ok {
		t.Errorf("derived an entry from a route-less source")
	}
	// Missing file → not derivable.
	missing := &db.DBFinding{ID: 2, CWEID: "CWE-22", CodePath: "Nope.java"}
	if _, _, ok := deriveDynamicVerifyEntry(missing, deriveCfg(dir)); ok {
		t.Errorf("derived an entry from a missing file")
	}
	// Unknown language (non-read failure) is fine: the regex layer is generic.
	finding2 := deriveFixture(t, dir, "Thing.py", `@app.route("/x")`+"\n")
	if _, _, ok := deriveDynamicVerifyEntry(finding2, deriveCfg(dir)); ok {
		t.Errorf("derived an entry without a servlet/spring route")
	}
}

// M7-2: getParameterValues derives a multi-value query entry.
func TestDeriveDynamicVerifyEntryParamValues(t *testing.T) {
	dir := t.TempDir()
	src := `package x;
@WebServlet("/sqli/BenchmarkTest00014")
public class BenchmarkTest00014 extends HttpServlet {
  public void doPost(HttpServletRequest request, HttpServletResponse response) {
    String[] values = request.getParameterValues("vector");
    String bar = values[1];
  }
}
`
	finding := deriveFixture(t, dir, "BenchmarkTest00014.java", src)
	entry, note, ok := deriveDynamicVerifyEntry(finding, deriveCfg(dir))
	if !ok {
		t.Fatalf("derivation failed")
	}
	if entry.Method != "POST" || entry.TaintPosition != "query" || entry.QueryParam != "vector" || !entry.TaintMulti {
		t.Errorf("entry = %+v", entry)
	}
	if !strings.Contains(note, "多值") {
		t.Errorf("note should mention multi: %q", note)
	}
}

// M7-2/3: getHeaders and @RequestHeader derive header entries (multi / single).
func TestDeriveDynamicVerifyEntryHeadersAnno(t *testing.T) {
	dir := t.TempDir()
	src := `package x;
@PostMapping("/h")
public class C {
  public void doPost(HttpServletRequest request) {
    Enumeration<String> hs = request.getHeaders("X-Forwarded-For");
    String bar = request.getHeader("X-Bench-Key");
  }
}
`
	finding := deriveFixture(t, dir, "H.java", src)
	entry, _, ok := deriveDynamicVerifyEntry(finding, deriveCfg(dir))
	if !ok {
		t.Fatalf("derivation failed")
	}
	if entry.TaintPosition != "header:X-Forwarded-For" || !entry.TaintMulti {
		t.Errorf("getHeaders should win with multi: %+v", entry)
	}
}

// M7-3: proxy-feature sources without an explicit accessor probe candidates.
func TestDeriveDynamicVerifyEntryProxyCandidate(t *testing.T) {
	dir := t.TempDir()
	src := `package x;
@WebServlet("/trustbound/BenchmarkTest00051")
public class BenchmarkTest00051 extends HttpServlet {
  public void doPost(HttpServletRequest request, HttpServletResponse response) {
    String ip = request.getRemoteAddr();
    boolean trusted = ip.startsWith("10.");
  }
}
`
	finding := deriveFixture(t, dir, "BenchmarkTest00051.java", src)
	entry, note, ok := deriveDynamicVerifyEntry(finding, deriveCfg(dir))
	if !ok {
		t.Fatalf("derivation failed")
	}
	if entry.TaintPosition != "header:X-Forwarded-For" {
		t.Errorf("expected proxy candidate header, got %+v", entry)
	}
	if !strings.Contains(note, "候选") {
		t.Errorf("note should mention candidate: %q", note)
	}
}
