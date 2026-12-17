package audit

import (
	"regexp"
	"strings"
	"testing"
)

func TestReceiverForLine(t *testing.T) {
	cases := []struct {
		name    string
		line    string
		matchAt int
		want    string
	}{
		{"simple receiver", "conn.open()", strings.Index("conn.open()", "open"), "conn"},
		{"qualified chain", "java.lang.Class.forName(x)", strings.Index("java.lang.Class.forName(x)", "forName"), "java.lang.Class"},
		{"one-level call receiver", "getClass().getResourceAsStream(p)", strings.Index("getClass().getResourceAsStream(p)", "getResourceAsStream"), "getClass"},
		{"chain with call", "loader.getSystemClassLoader().getResourceAsStream(p)", strings.Index("loader.getSystemClassLoader().getResourceAsStream(p)", "getResourceAsStream"), "loader.getSystemClassLoader"},
		{"no receiver", "executeQuery(q)", strings.Index("executeQuery(q)", "executeQuery"), ""},
		{"static unqualified", "forName(x)", strings.Index("forName(x)", "forName"), ""},
		{"whitespace before dot", "obj  .  getMethod(m)", strings.Index("obj  .  getMethod(m)", "getMethod"), "obj"},
		{"member access no call", "a.b.open()", strings.Index("a.b.open()", "open"), "a.b"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := receiverForLine(tc.line, tc.matchAt); got != tc.want {
				t.Errorf("receiverForLine(%q, %d) = %q, want %q", tc.line, tc.matchAt, got, tc.want)
			}
		})
	}
}

func TestScanPrescanLinePopulatesReceiver(t *testing.T) {
	matchers := []prescanMatcher{{
		language: Java, cwe: "CWE-89",
		regex: regexp.MustCompile(`\b(executeQuery)\b`),
	}}
	sites := []SinkSite{}
	scanPrescanLine(
		`ResultSet rs = connection.createStatement().executeQuery(sql);`,
		3, "src/A.java", matchers, 100,
		map[string]struct{}{}, map[string]int{}, map[string]struct{}{}, &sites,
	)
	if len(sites) != 1 {
		t.Fatalf("sites = %+v, want one", sites)
	}
	if got := sites[0].Receiver; got != "connection.createStatement" {
		t.Errorf("Receiver = %q, want %q", got, "connection.createStatement")
	}
}

func TestSiteRank(t *testing.T) {
	notRanked := len(SitePriority)
	cases := []struct {
		name     string
		symbol   string
		receiver string
		want     int
	}{
		{"exact resource", "getResourceAsStream", "", 0},
		{"case-insensitive", "GetResourceAsStream", "ClassLoader", 0},
		{"compound receiver", "forName", "Class", 5},
		{"bare tail matches compound", "forName", "", 5},
		{"invoke exact", "invoke", "", 8},
		{"method.invoke compound", "invoke", "Method", 8},
		{"ordinary sink", "executeQuery", "stmt", notRanked},
		{"empty symbol", "", "", notRanked},
		{"getMethod", "getMethod", "clazz", 7},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SiteRank(tc.symbol, tc.receiver); got != tc.want {
				t.Errorf("SiteRank(%q, %q) = %d, want %d", tc.symbol, tc.receiver, got, tc.want)
			}
		})
	}
}

func TestSiteDeepDiveEligible(t *testing.T) {
	if !SiteDeepDiveEligible(0) || !SiteDeepDiveEligible(len(SitePriority)-1) {
		t.Errorf("priority ranks must be eligible")
	}
	if SiteDeepDiveEligible(len(SitePriority)) || SiteDeepDiveEligible(-1) {
		t.Errorf("non-priority ranks must not be eligible")
	}
}

func TestRankSites(t *testing.T) {
	sites := []SinkSite{
		{Symbol: "executeQuery", Path: "b.java", Line: 1},
		{Symbol: "invoke", Path: "a.java", Line: 2},
		{Symbol: "getResourceAsStream", Path: "a.java", Line: 1},
		{Symbol: "getResourceAsStream", Path: "a.java", Line: 2},
	}
	ranked := RankSites(sites)
	if len(ranked) != 4 {
		t.Fatalf("len = %d, want 4", len(ranked))
	}
	wantSymbols := []string{"getResourceAsStream", "getResourceAsStream", "invoke", "executeQuery"}
	for i, want := range wantSymbols {
		if ranked[i].Symbol != want {
			t.Errorf("ranked[%d].Symbol = %q, want %q", i, ranked[i].Symbol, want)
		}
	}
	// Path/line tiebreak within the same rank.
	if ranked[0].Line != 1 || ranked[1].Line != 2 {
		t.Errorf("same-rank ordering by line broken: %+v", ranked[:2])
	}
}

func TestDeepDiveSeedHypotheses(t *testing.T) {
	if got := DeepDiveSeedHypotheses("java", "CWE-502", 0); len(got) != 1 || got[0] != "seed-java-deser-classchain" {
		t.Errorf("java CWE-502 = %v", got)
	}
	if got := DeepDiveSeedHypotheses("java", "CWE-78", 0); len(got) != 1 || got[0] != "seed-java-resource-chain" {
		t.Errorf("java resource-loading = %v", got)
	}
	if got := DeepDiveSeedHypotheses("java", "CWE-78", len(SitePriority)); got != nil {
		t.Errorf("non-eligible rank = %v, want nil", got)
	}
	if got := DeepDiveSeedHypotheses("javascript", "CWE-502", 0); got != nil {
		t.Errorf("non-java = %v, want nil", got)
	}
}
