package server

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/audit"
	"github.com/Autumn-27/artex/db"
)

func coverageRow(kind, status, symbol, path string, line int) db.AuditCoverage {
	return db.AuditCoverage{
		Kind: kind, Status: status, Language: audit.Java, CWE: "CWE-502",
		Symbol: symbol, Path: path, Line: line,
	}
}

func TestSiteDeepDiveCandidates(t *testing.T) {
	rows := []db.AuditCoverage{
		coverageRow(audit.CoverageKindSinkSite, audit.CoverageStatusBenign, "getResourceAsStream", "a.java", 3),
		coverageRow(audit.CoverageKindSinkSite, audit.CoverageStatusPlanned, "invoke", "c.java", 9),
		coverageRow(audit.CoverageKindSinkSite, audit.CoverageStatusPlanned, "getResourceAsStream", "a.java", 1),
		coverageRow(audit.CoverageKindSinkSite, audit.CoverageStatusCandidate, "getResourceAsStream", "f.java", 5),
		coverageRow(audit.CoverageKindSinkSite, audit.CoverageStatusExempt, "loadClass", "g.java", 2),
		coverageRow(audit.CoverageKindSinkSite, audit.CoverageStatusScanned, "executeQuery", "h.java", 4),
		coverageRow(audit.CoverageKindModule, audit.CoverageStatusPlanned, "getResourceAsStream", "m", 0),
	}
	candidates := siteDeepDiveCandidates(rows, 0, 8)
	if len(candidates) != 3 {
		t.Fatalf("candidates = %+v, want 3 (planned before benign, candidate/exempt/ordinary symbols excluded)", candidates)
	}
	// planned rows first: a.java:1 (rank 0) then c.java:9 (rank 8), then benign a.java:3.
	if candidates[0].Path != "a.java" || candidates[0].Line != 1 {
		t.Errorf("candidates[0] = %s:%d, want a.java:1", candidates[0].Path, candidates[0].Line)
	}
	if candidates[1].Path != "c.java" || candidates[1].Line != 9 {
		t.Errorf("candidates[1] = %s:%d, want c.java:9", candidates[1].Path, candidates[1].Line)
	}
	if candidates[2].Status != audit.CoverageStatusBenign {
		t.Errorf("candidates[2] status = %q, want benign", candidates[2].Status)
	}

	// Cap accounting: existing deep dives count against the per-round cap.
	if got := siteDeepDiveCandidates(rows, 7, 8); len(got) != 1 {
		t.Errorf("remaining=1 candidates = %d, want 1", len(got))
	}
	if got := siteDeepDiveCandidates(rows, 8, 8); got != nil {
		t.Errorf("cap reached candidates = %+v, want nil", got)
	}
}

func TestSiteDeepDiveCandidatesUsesReceiverFromEvidence(t *testing.T) {
	row := coverageRow(audit.CoverageKindSinkSite, audit.CoverageStatusPlanned, "forName", "x.java", 7)
	// "forName" is only a deep-dive candidate when the receiver says Class.
	row.Evidence = json.RawMessage(`{"receiver":"Class"}`)
	got := siteDeepDiveCandidates([]db.AuditCoverage{row}, 0, 8)
	if len(got) != 1 {
		t.Fatalf("receiver-qualified forName excluded: %+v", got)
	}
	row.Evidence = nil
	if got := siteDeepDiveCandidates([]db.AuditCoverage{row}, 0, 8); len(got) != 1 {
		t.Fatalf("bare forName tail should still rank: %+v", got)
	}
	row.Symbol = "executeQuery"
	row.Evidence = json.RawMessage(`{"receiver":"Class"}`)
	if got := siteDeepDiveCandidates([]db.AuditCoverage{row}, 0, 8); len(got) != 0 {
		t.Fatalf("ordinary symbol with receiver = %+v, want none", got)
	}
}

func TestAuditSiteDeepDiveSeedPayload(t *testing.T) {
	site := audit.SinkSite{
		Language: audit.Java, CWE: "CWE-502", Path: "src/main/java/A.java",
		Line: 12, Symbol: "getResourceAsStream", Receiver: "ClassLoader",
		SinkKey: "abc123",
	}
	seed := auditSiteDeepDiveSeed(site)
	if seed.Phase != audit.PhaseDetect || seed.Priority != 9 || !seed.DeepDive || seed.Site == nil {
		t.Fatalf("seed = %+v", seed)
	}
	if seed.Key != "S4D:java:CWE-502:abc123" {
		t.Errorf("seed key = %q", seed.Key)
	}
	if len(seed.SinkKeys) != 1 || seed.SinkKeys[0] != "abc123" {
		t.Errorf("seen sink keys = %+v", seed.SinkKeys)
	}
	if len(seed.SeedHypotheses) != 1 || seed.SeedHypotheses[0] != "seed-java-deser-classchain" {
		t.Errorf("seed hypotheses = %+v", seed.SeedHypotheses)
	}

	payload := auditSeedPayload(seed, 2)
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	var parsed struct {
		Audit struct {
			Phase    string `json:"phase"`
			Round    int    `json:"round"`
			SeedKey  string `json:"seed_key"`
			DeepDive bool   `json:"deep_dive"`
			Site     struct {
				Language string `json:"language"`
				CWE      string `json:"cwe"`
				Path     string `json:"path"`
				Line     int    `json:"line"`
				Symbol   string `json:"symbol"`
				Receiver string `json:"receiver"`
				SinkKey  string `json:"sink_key"`
			} `json:"site"`
			SeedHypotheses []string `json:"seed_hypotheses"`
			SinkKeys       []string `json:"sink_keys"`
		} `json:"audit"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	a := parsed.Audit
	if a.Phase != audit.PhaseDetect || a.Round != 2 || a.SeedKey != seed.Key || !a.DeepDive {
		t.Errorf("audit payload = %+v", a)
	}
	if a.Site.Path != site.Path || a.Site.Line != site.Line || a.Site.Receiver != site.Receiver || a.Site.SinkKey != site.SinkKey {
		t.Errorf("site payload = %+v", a.Site)
	}
	if len(a.SeedHypotheses) != 1 || a.SeedHypotheses[0] != "seed-java-deser-classchain" {
		t.Errorf("seed_hypotheses = %+v", a.SeedHypotheses)
	}
}

func TestAuditSinkSiteEvidenceRoundTrip(t *testing.T) {
	if got := auditSinkSiteEvidence(audit.SinkSite{Symbol: "x"}); got != nil {
		t.Errorf("empty receiver evidence = %s, want nil", got)
	}
	site := audit.SinkSite{Symbol: "getResourceAsStream", Receiver: "ClassLoader"}
	row := coverageRow(audit.CoverageKindSinkSite, audit.CoverageStatusPlanned, site.Symbol, "a.java", 3)
	row.Evidence = auditSinkSiteEvidence(site)
	if got := auditCoverageReceiver(row); got != "ClassLoader" {
		t.Errorf("auditCoverageReceiver = %q, want ClassLoader", got)
	}
	row.Evidence = nil
	if got := auditCoverageReceiver(row); got != "" {
		t.Errorf("auditCoverageReceiver(nil) = %q, want empty", got)
	}
	// CoverageRow mapping carries the receiver to workers.
	if row := auditCoverageRow(row); row.Receiver != "" {
		t.Errorf("auditCoverageRow(nil evidence).Receiver = %q", row.Receiver)
	}
}
