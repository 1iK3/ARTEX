package audit

import (
	"path/filepath"
	"testing"
)

func TestQualifiedSinkSymbol(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"requests.get", "requests.get"},
		{"io.open", "io.open"},
		{"os.path.join", "os.path.join"},
		{"std::fs::File::open", "std.fs.File.open"},
		{"PIL.Image.open(user_url)", "PIL.Image.open"},
		{"requests.get(verify=False)", "requests.get"},
		{"flask.request.args", "flask.request.args"},
		// Bare generic or short names stay skipped — no qualifier to make
		// the match precise.
		{"open", ""},
		{"get", ""},
		{"read", ""},
		{"set", ""},
		// Non-identifier garbage stays skipped.
		{"open(", ""},
		{"a..b", ""},
		{"1st.foo", ""},
		{"foo.bar-baz", ""},
	}
	for _, tc := range cases {
		if got := qualifiedSinkSymbol(tc.raw); got != tc.want {
			t.Errorf("qualifiedSinkSymbol(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

// TestPrescanPythonQualifiedSinkSymbols pins the generic-skip fallback
// end-to-end: qualified forms (io.open, os.open) produce sites, and the bare
// builtin open() is kept for Python (high-signal CWE-22 sink by design — see
// pythonBareOpenKept). The import line is a declaration and is filtered.
func TestPrescanPythonQualifiedSinkSymbols(t *testing.T) {
	root := t.TempDir()
	writeAuditTestFile(t, filepath.Join(root, "app.py"), `import io, os
with io.open(path, "rb") as f:
    pass
f = open(path, "rb")
g = os.open(path, os.O_RDONLY)
`)
	profile, err := ProfileSource(root, PrescanLimits{})
	if err != nil {
		t.Fatalf("ProfileSource: %v", err)
	}
	result, err := Prescan(root, profile, prescanPlan(Python, "CWE-22"), mustLoadRegistry(t), PrescanLimits{})
	if err != nil {
		t.Fatalf("Prescan: %v", err)
	}
	bySymbol := map[string]SinkSite{}
	for _, site := range result.Sites {
		bySymbol[site.Symbol] = site
	}
	if _, ok := bySymbol["io.open"]; !ok {
		t.Errorf("sites = %+v, want io.open site (qualified fallback)", result.Sites)
	}
	if _, ok := bySymbol["os.open"]; !ok {
		t.Errorf("sites = %+v, want os.open site (qualified fallback)", result.Sites)
	}
	if site, ok := bySymbol["open"]; !ok || site.Line != 4 {
		t.Errorf("sites = %+v, want bare open site on line 4 (Python builtin exception)", result.Sites)
	}
	if len(result.Sites) != 3 {
		t.Errorf("sites = %+v, want exactly 3 (io.open, open, os.open)", result.Sites)
	}
}
