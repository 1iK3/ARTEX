package audit

import (
	"path/filepath"
	"testing"
)

// writeAuditTestFile is defined in prescan_test.go (same package).

func sitesWithPattern(sites []SinkSite) []SinkSite {
	out := make([]SinkSite, 0, 1)
	for _, site := range sites {
		if site.PatternID != "" {
			out = append(out, site)
		}
	}
	return out
}

func TestPrescanPatternCheckProtoPollution(t *testing.T) {
	root := t.TempDir()
	writeAuditTestFile(t, filepath.Join(root, "app.js"), `function merge(target, source) {
  for (const key in source) {
    target[key] = merge(target[key], source[key]);
  }
  return target;
}
`)
	profile, err := ProfileSource(root, PrescanLimits{})
	if err != nil {
		t.Fatalf("ProfileSource: %v", err)
	}
	result, err := Prescan(root, profile, prescanPlan(JavaScript, "CWE-1321"), mustLoadRegistry(t), PrescanLimits{})
	if err != nil {
		t.Fatalf("Prescan: %v", err)
	}
	patternSites := sitesWithPattern(result.Sites)
	if len(patternSites) != 1 {
		t.Fatalf("pattern sites = %+v, want one", patternSites)
	}
	site := patternSites[0]
	if site.PatternID != "proto-pollution-forin-merge" {
		t.Fatalf("PatternID = %q, want proto-pollution-forin-merge", site.PatternID)
	}
	if site.CWE != "CWE-1321" || site.Language != JavaScript || site.Path != "app.js" || site.Line != 2 || site.Symbol != "forInMerge" {
		t.Fatalf("site = %+v", site)
	}
	if site.SinkKey == "" || len(site.SinkKey) != 64 {
		t.Fatalf("SinkKey = %q, want 64-hex", site.SinkKey)
	}
}

func TestPrescanPatternCheckFiltered(t *testing.T) {
	root := t.TempDir()
	writeAuditTestFile(t, filepath.Join(root, "app.js"), `function merge(target, source) {
  for (const key in source) {
    if (key === "__proto__" || key === "constructor" || key === "prototype") continue;
    target[key] = merge(target[key], source[key]);
  }
  return target;
}
`)
	profile, err := ProfileSource(root, PrescanLimits{})
	if err != nil {
		t.Fatalf("ProfileSource: %v", err)
	}
	result, err := Prescan(root, profile, prescanPlan(JavaScript, "CWE-1321"), mustLoadRegistry(t), PrescanLimits{})
	if err != nil {
		t.Fatalf("Prescan: %v", err)
	}
	if len(sitesWithPattern(result.Sites)) != 0 {
		t.Fatalf("pattern sites = %+v, want none when __proto__ is filtered", result.Sites)
	}
}

func TestPrescanPatternCheckNoRecursion(t *testing.T) {
	root := t.TempDir()
	writeAuditTestFile(t, filepath.Join(root, "app.js"), `for (const key in obj) {
  console.log(key);
}
`)
	profile, err := ProfileSource(root, PrescanLimits{})
	if err != nil {
		t.Fatalf("ProfileSource: %v", err)
	}
	result, err := Prescan(root, profile, prescanPlan(JavaScript, "CWE-1321"), mustLoadRegistry(t), PrescanLimits{})
	if err != nil {
		t.Fatalf("Prescan: %v", err)
	}
	if len(sitesWithPattern(result.Sites)) != 0 {
		t.Fatalf("pattern sites = %+v, want none without recursive index access", result.Sites)
	}
}

func TestPrescanPatternCheckPlannedDirectionOnly(t *testing.T) {
	root := t.TempDir()
	writeAuditTestFile(t, filepath.Join(root, "app.js"), `function merge(target, source) {
  for (const key in source) {
    target[key] = merge(target[key], source[key]);
  }
}
`)
	profile, err := ProfileSource(root, PrescanLimits{})
	if err != nil {
		t.Fatalf("ProfileSource: %v", err)
	}
	// CWE-1321 not planned: the pattern must not fire.
	result, err := Prescan(root, profile, prescanPlan(JavaScript, "CWE-78"), mustLoadRegistry(t), PrescanLimits{})
	if err != nil {
		t.Fatalf("Prescan: %v", err)
	}
	for _, site := range result.Sites {
		if site.PatternID != "" {
			t.Fatalf("unplanned pattern site leaked: %+v", site)
		}
	}
}
