package db

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/audit"
)

// defectMergeEvidence builds a MarshalCodeEvidence-ready payload the way the
// agent layer does (validation + canonical marshaling including sink_sites
// seeding). status/confidence drive the merge upgrade semantics.
func defectMergeEvidence(cwe, path, title string, line int, symbol string, status string, confidence float64) json.RawMessage {
	ev := audit.CodeEvidence{
		Version:    audit.CodeEvidenceVersion,
		CWEID:      cwe,
		Title:      title,
		Severity:   audit.SeverityMedium,
		Confidence: confidence,
		Verification: audit.Verification{
			Status: status,
			Method: audit.MethodTaintTrace,
			Reason: "source-to-sink trace",
		},
		Location: audit.CodeLocation{Path: path, Line: line, Symbol: symbol},
		Source:   &audit.CodeLocation{Path: path, Line: 1, Symbol: "user_input"},
		Sink:     &audit.CodeLocation{Path: path, Line: line, Symbol: symbol},
		Trace: []audit.TraceStep{
			{Path: path, Line: 1, Symbol: "user_input", Note: "entry"},
			{Path: path, Line: line, Symbol: symbol, Note: "sink"},
		},
		Sanitizers: []audit.SanitizerVerdict{{Symbol: "no_sanitizer", Verdict: audit.SanitizerMissing}},
		Analysis:   audit.Analysis{Phase: "S3", Round: 1, Backend: "codegraph"},
	}
	raw, err := audit.MarshalCodeEvidence(ev)
	if err != nil {
		panic(fmt.Sprintf("marshal test evidence: %v", err))
	}
	return raw
}

func defectMergeTask(t *testing.T, d *DB) (*Task, *ExplorationStore) {
	t.Helper()
	stamp := time.Now().UnixNano()
	task, err := d.CreateTaskWithOptions(fmt.Sprintf("defect merge %d", stamp), "merge", TaskCreateOptions{
		Mode:        TaskModeCodeAudit,
		AuditConfig: json.RawMessage(`{"source_type":"zip","upload_id":"u"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return task, d.Exploration(task.ExplorationID)
}

func defectMergeRecord(t *testing.T, task *Task, store *ExplorationStore, cwe, path, title string, line int, symbol, status string, confidence float64) (*RecordedFinding, error) {
	t.Helper()
	raw := defectMergeEvidence(cwe, path, title, line, symbol, status, confidence)
	return store.RecordFinding(context.Background(), RecordFindingInput{
		TaskID:        task.ID,
		ExplorationID: task.ExplorationID,
		VulnClass:     cwe,
		Name:          title,
		Severity:      audit.SeverityMedium,
		Summary:       title,
		Evidence:      "poc: curl -v http://target/upload?name=..%2fetc%2fpasswd",
		Worker:        "code_worker",
		CWEID:         cwe,
		CodePath:      path,
		CodeLine:      line,
		CodeSymbol:    symbol,
		Confidence:    confidence,
		Verification:  status,
		DedupeKey:     audit.DedupeKey(cwe, path, line, symbol),
		CodeEvidence:  raw,
		AuditRound:    1,
		AuditPhase:    "S3",
	})
}

// TestDefectMergeNearbyLines verifies the A1 defect grouping: two reports of
// the same CWE+file at nearby lines become ONE finding carrying both sink
// sites, while a distant site stays its own finding and an exact duplicate is
// still a plain dedupe hit.
func TestDefectMergeNearbyLines(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	task, store := defectMergeTask(t, d)

	a, err := defectMergeRecord(t, task, store, "CWE-22", "app.py", "Path traversal in download", 10, "open", audit.VerificationCandidate, 0.7)
	if err != nil || a == nil || a.Duplicate || a.FindingID <= 0 {
		t.Fatalf("first finding = %+v, %v", a, err)
	}

	// Nearby site (line 11) merges into the survivor: same id, duplicate=true.
	b, err := defectMergeRecord(t, task, store, "CWE-22", "app.py", "Path traversal in download", 11, "send_file", audit.VerificationCandidate, 0.75)
	if err != nil || b == nil {
		t.Fatalf("second finding = %+v, %v", b, err)
	}
	if !b.Duplicate || b.FindingID != a.FindingID {
		t.Fatalf("nearby report did not merge: %+v (want id %d, duplicate)", b, a.FindingID)
	}
	if b.NodeID != a.NodeID {
		t.Fatalf("merged finding node id = %d, want %d", b.NodeID, a.NodeID)
	}

	finding, err := d.GetFinding(a.FindingID)
	if err != nil || finding == nil {
		t.Fatalf("GetFinding = %+v, %v", finding, err)
	}
	var ce audit.CodeEvidence
	if err := json.Unmarshal(finding.CodeEvidence, &ce); err != nil {
		t.Fatal(err)
	}
	want := []audit.SinkSiteRef{
		{Path: "app.py", Line: 10, Symbol: "open"},
		{Path: "app.py", Line: 11, Symbol: "send_file"},
	}
	if len(ce.SinkSites) != 2 || ce.SinkSites[0] != want[0] || ce.SinkSites[1] != want[1] {
		t.Fatalf("sink_sites = %#v, want %#v", ce.SinkSites, want)
	}
	if ce.Confidence != 0.75 {
		t.Fatalf("merged confidence = %v, want 0.75", ce.Confidence)
	}

	// A distant site is a separate defect.
	c, err := defectMergeRecord(t, task, store, "CWE-22", "app.py", "Path traversal in read", 100, "read_text", audit.VerificationCandidate, 0.7)
	if err != nil || c == nil || c.Duplicate {
		t.Fatalf("distant finding = %+v, %v", c, err)
	}
	if c.FindingID == a.FindingID {
		t.Fatalf("distant site merged into %d", a.FindingID)
	}

	// An exact duplicate (same line+symbol) stays a plain dedupe hit and does
	// not grow sink_sites again.
	dup, err := defectMergeRecord(t, task, store, "CWE-22", "app.py", "Path traversal in download", 10, "open", audit.VerificationCandidate, 0.7)
	if err != nil || dup == nil || !dup.Duplicate || dup.FindingID != a.FindingID {
		t.Fatalf("exact duplicate = %+v, %v", dup, err)
	}
	finding, err = d.GetFinding(a.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(finding.CodeEvidence, &ce); err != nil {
		t.Fatal(err)
	}
	if len(ce.SinkSites) != 2 {
		t.Fatalf("exact duplicate grew sink_sites: %#v", ce.SinkSites)
	}

	var cnt int
	if err := d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, task.ID).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 2 {
		t.Fatalf("findings rows = %d, want 2 (one merged cluster + one distant)", cnt)
	}
	var group string
	if err := d.QueryRow(`SELECT defect_group FROM findings WHERE id=$1`, a.FindingID).Scan(&group); err != nil {
		t.Fatal(err)
	}
	if want := "CWE-22|app.py|L10"; group != want {
		t.Fatalf("defect_group = %q, want %q", group, want)
	}
}

// TestDefectMergeVerificationUpgrade verifies that a stronger report merged
// into the survivor upgrades verification/confidence and carries its chain.
func TestDefectMergeVerificationUpgrade(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	task, store := defectMergeTask(t, d)

	a, err := defectMergeRecord(t, task, store, "CWE-89", "dao.go", "SQLi in find", 10, "query", audit.VerificationCandidate, 0.5)
	if err != nil || a == nil || a.Duplicate {
		t.Fatalf("candidate finding = %+v, %v", a, err)
	}
	b, err := defectMergeRecord(t, task, store, "CWE-89", "dao.go", "SQLi in find", 11, "query2", audit.VerificationConfirmed, 0.9)
	if err != nil || b == nil || !b.Duplicate || b.FindingID != a.FindingID {
		t.Fatalf("confirmed report = %+v, %v", b, err)
	}

	finding, err := d.GetFinding(a.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if finding.Verification != audit.VerificationConfirmed {
		t.Fatalf("verification = %q, want confirmed", finding.Verification)
	}
	if finding.Confidence != 0.9 {
		t.Fatalf("confidence = %v, want 0.9", finding.Confidence)
	}
	var ce audit.CodeEvidence
	if err := json.Unmarshal(finding.CodeEvidence, &ce); err != nil {
		t.Fatal(err)
	}
	if ce.Verification.Status != audit.VerificationConfirmed || ce.Verification.Method != audit.MethodTaintTrace {
		t.Fatalf("evidence verification = %+v", ce.Verification)
	}
	if ce.Sink == nil || ce.Sink.Symbol != "query2" {
		t.Fatalf("confirmed chain not adopted: sink = %+v", ce.Sink)
	}
	if len(ce.SinkSites) != 2 {
		t.Fatalf("sink_sites = %#v, want 2 sites", ce.SinkSites)
	}

	// A refuted re-report must NOT downgrade the surviving confirmed finding.
	c, err := defectMergeRecord(t, task, store, "CWE-89", "dao.go", "SQLi in find", 12, "query3", audit.VerificationRefuted, 0.9)
	if err != nil || c == nil || !c.Duplicate || c.FindingID != a.FindingID {
		t.Fatalf("refuted report = %+v, %v", c, err)
	}
	finding, err = d.GetFinding(a.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if finding.Verification != audit.VerificationConfirmed {
		t.Fatalf("refuted report downgraded finding: %q", finding.Verification)
	}
	if err := json.Unmarshal(finding.CodeEvidence, &ce); err != nil {
		t.Fatal(err)
	}
	if len(ce.SinkSites) != 3 {
		t.Fatalf("sink_sites after refuted site = %#v, want 3", ce.SinkSites)
	}
}

// TestDefectMergeAddCodeFindingPath covers the standalone AddCodeFinding path.
func TestDefectMergeAddCodeFindingPath(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	task, _ := defectMergeTask(t, d)

	first := func(line int) (int64, bool, error) {
		raw := defectMergeEvidence("CWE-78", "cmd.go", "OS command injection", line, "exec", audit.VerificationCandidate, 0.6)
		return d.AddCodeFinding(CodeFindingInput{
			TaskID: task.ID, CWEID: "CWE-78", Title: "OS command injection", Severity: "medium",
			Summary: "cmd", Evidence: "poc", Worker: "code_worker",
			CodePath: "cmd.go", CodeLine: line, CodeSymbol: "exec", Confidence: 0.6,
			Verification: "candidate", DedupeKey: audit.DedupeKey("CWE-78", "cmd.go", line, "exec"),
			CodeEvidence: raw, AuditRound: 1, AuditPhase: "S3",
		})
	}
	id, dup, err := first(20)
	if err != nil || dup || id <= 0 {
		t.Fatalf("first AddCodeFinding id=%d dup=%v err=%v", id, dup, err)
	}
	id2, dup2, err := first(21)
	if err != nil {
		t.Fatal(err)
	}
	if !dup2 || id2 != id {
		t.Fatalf("nearby AddCodeFinding did not merge: id=%d dup=%v (want %d, true)", id2, dup2, id)
	}
	var cnt int
	if err := d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, task.ID).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 1 {
		t.Fatalf("findings rows = %d, want 1", cnt)
	}
}
