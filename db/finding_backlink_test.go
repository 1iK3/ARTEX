package db

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/audit"
)

// TestAppendFindingDynamicValidation covers the M1 evidence backlink: a
// completed IAST run appends its validation id to the finding's
// code_evidence.dynamic_validations (deduped, newest first), keeps the
// exploration node payload in sync, and never crosses task ownership.
func TestAppendFindingDynamicValidation(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	tk, err := d.CreateTask("动态验证回链测试", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id IN (SELECT id FROM findings WHERE task_id=$1)`, tk.ID)
		_, _ = d.Exec(`DELETE FROM findings WHERE task_id=$1`, tk.ID)
		_ = d.DeleteTask(tk.ID)
	}()

	ev, err := audit.MarshalCodeEvidence(audit.CodeEvidence{
		CWEID:      "CWE-89",
		Title:      "SQL injection in SQLI.jdbc_sqli_vul",
		Severity:   "high",
		Confidence: 0.95,
		Location:   audit.CodeLocation{Path: "src/SQLI.java", Line: 67, Symbol: "jdbc_sqli_vul"},
	})
	if err != nil {
		t.Fatal(err)
	}
	es := d.Exploration(tk.ExplorationID)
	first, err := es.RecordFinding(t.Context(), RecordFindingInput{
		TaskID:        tk.ID,
		ExplorationID: tk.ExplorationID,
		VulnClass:     "CWE-89",
		Name:          "SQL injection in SQLI.jdbc_sqli_vul",
		Severity:      "high",
		Summary:       "tainted username concatenated into SQL reaches Statement.executeQuery",
		Evidence:      "poc: ' OR '1'='1",
		Worker:        "auditor",
		CWEID:         "CWE-89",
		CodePath:      "src/SQLI.java",
		CodeLine:      67,
		CodeSymbol:    "jdbc_sqli_vul",
		Confidence:    0.95,
		Verification:  "confirmed",
		CodeEvidence:  ev,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, vid := range []int64{7, 3, 7} {
		if err := d.AppendFindingDynamicValidation(t.Context(), tk.ID, first.FindingID, vid); err != nil {
			t.Fatalf("append %d: %v", vid, err)
		}
	}

	got, err := d.GetFinding(first.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	var stored audit.CodeEvidence
	if err := json.Unmarshal(got.CodeEvidence, &stored); err != nil {
		t.Fatalf("decode finding code_evidence: %v", err)
	}
	if want := []int64{7, 3}; len(stored.DynamicValidations) != 2 ||
		stored.DynamicValidations[0] != want[0] || stored.DynamicValidations[1] != want[1] {
		t.Fatalf("dynamic_validations = %v, want %v", stored.DynamicValidations, want)
	}

	// The graph view reads the node payload; it must agree with the finding.
	var payloadRaw []byte
	if err := d.QueryRow(`SELECT payload FROM exploration_nodes WHERE id=$1`, first.NodeID).Scan(&payloadRaw); err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(payloadRaw, &payload); err != nil {
		t.Fatal(err)
	}
	ce, ok := payload["code_evidence"].(map[string]any)
	if !ok {
		t.Fatalf("node payload code_evidence = %#v", payload["code_evidence"])
	}
	refs, ok := ce["dynamic_validations"].([]any)
	if !ok || len(refs) != 2 || refs[0].(float64) != 7 || refs[1].(float64) != 3 {
		t.Fatalf("node dynamic_validations = %#v", ce["dynamic_validations"])
	}

	// Ownership: a different task id must not touch the finding.
	other, err := d.CreateTask("回链越权测试", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(other.ID) }()
	if err := d.AppendFindingDynamicValidation(t.Context(), other.ID, first.FindingID, 99); err == nil {
		t.Fatal("append with foreign task id must fail")
	}
}
