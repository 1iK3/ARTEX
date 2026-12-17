package audit

// Fixture-anchored prescan tests: pin the real benchmark fixtures
// (docs/audit-benchmarks/fixtures) to the sink-site expectations the kali
// E2E checklist (§11 of the 2026-12-17 design doc) depends on. They skip in
// module-only checkouts where the docs tree is absent.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fixturesRoot resolves docs/audit-benchmarks/fixtures relative to the audit
// package (tests run with the package directory as working directory).
func fixturesRoot(t *testing.T) string {
	t.Helper()
	for _, rel := range []string{"../docs/audit-benchmarks/fixtures", "docs/audit-benchmarks/fixtures"} {
		if info, err := os.Stat(rel); err == nil && info.IsDir() {
			return rel
		}
	}
	t.Skipf("benchmark fixtures tree not present (looked for docs/audit-benchmarks/fixtures)")
	return ""
}

func prescanFixture(t *testing.T, fixtureRel, language string, cwes ...string) PrescanResult {
	t.Helper()
	root := filepath.Join(fixturesRoot(t), fixtureRel)
	profile, err := ProfileSource(root, PrescanLimits{})
	if err != nil {
		t.Fatalf("ProfileSource(%s): %v", fixtureRel, err)
	}
	result, err := Prescan(root, profile, prescanPlan(language, cwes...), mustLoadRegistry(t), PrescanLimits{})
	if err != nil {
		t.Fatalf("Prescan(%s): %v", fixtureRel, err)
	}
	return result
}

func siteAt(sites []SinkSite, path string, line int) (SinkSite, bool) {
	for _, s := range sites {
		if strings.TrimPrefix(s.Path, "./") == path && s.Line == line {
			return s, true
		}
	}
	return SinkSite{}, false
}

// TestFixturePrescanPythonFlaskGroundTruth pins the CWE-918 SSRF sink
// (requests.get@app.py:17) — the E2E checklist item ② anchor for the real
// sink. The bare `open` CWE-22 sink at app.py:10 is intentionally NOT tagged:
// its short symbol is generic (genericSinkNames), and a bare `open` has no
// qualified prefix to make the match precise. Qualified forms (io.open,
// os.open) ARE tagged — see TestPrescanPythonQualifiedSinkSymbols. The
// finding-level sink_sites for the E2E run come from the worker report merge
// (A1 defect grouping), which is independent of prescan tagging.
func TestFixturePrescanPythonFlaskGroundTruth(t *testing.T) {
	result := prescanFixture(t, "python-flask", Python, "CWE-22", "CWE-918")
	if s, ok := siteAt(result.Sites, "app.py", 17); !ok || s.Symbol != "requests.get" {
		t.Errorf("missing CWE-918 sink requests.get@app.py:17 (got %+v)", result.Sites)
	}
	for _, site := range result.Sites {
		if site.CWE == "CWE-22" {
			t.Errorf("unexpected CWE-22 site %+v: bare open is generic-skipped by design", site)
		}
	}
}

// TestFixturePrescanNodeExpressGroundTruth pins the CWE-78 exec sink
// (app.js:8) and the CWE-1321 merge site — E2E checklist item ③.
func TestFixturePrescanNodeExpressGroundTruth(t *testing.T) {
	result := prescanFixture(t, "node-express", JavaScript, "CWE-78", "CWE-1321")
	if len(result.Sites) < 2 {
		t.Fatalf("sites = %+v, want >= 2 (exec:8, merge:12)", result.Sites)
	}
	if s, ok := siteAt(result.Sites, "app.js", 8); !ok || s.Symbol != "exec" {
		t.Errorf("missing CWE-78 sink exec@app.js:8 (got %+v)", result.Sites)
	}
	if _, ok := siteAt(result.Sites, "app.js", 12); !ok {
		t.Errorf("missing CWE-1321 sink site@app.js:12 (got %+v)", result.Sites)
	}
}

// TestFixturePrescanJavaSpringGroundTruth pins the CWE-89 executeQuery sink
// (UserController.java:16) and the CWE-78 exec site at the real statement
// (:25, receiver Runtime.getRuntime) — E2E items ②/③ and the 2026-12-17
// ground-truth review (exec without shell stays refuted). Comment-line noise
// sites (exec in the GT-2 note at :20-:22) are expected prescan behavior and
// tracked as a P1 tuning item (per-language comment stripping).
func TestFixturePrescanJavaSpringGroundTruth(t *testing.T) {
	result := prescanFixture(t, "java-spring", Java, "CWE-89", "CWE-78")
	rel := "src/main/java/com/example/UserController.java"
	if s, ok := siteAt(result.Sites, rel, 16); !ok || s.Symbol != "executeQuery" {
		t.Errorf("missing CWE-89 sink executeQuery@%s:16 (got %+v)", rel, result.Sites)
	}
	if s, ok := siteAt(result.Sites, rel, 25); !ok || s.Symbol != "exec" || s.Receiver != "Runtime.getRuntime" {
		t.Errorf("missing CWE-78 sink exec@%s:25 (receiver Runtime.getRuntime) (got %+v)", rel, result.Sites)
	}
}
