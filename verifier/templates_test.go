package verifier

import (
	"strings"
	"testing"
)

func TestSupportedCWEsIncludesM8Entries(t *testing.T) {
	for _, cwe := range []string{"CWE-501"} {
		if !SupportedCWE(cwe) {
			t.Fatalf("SupportedCWE(%s) = false, want true", cwe)
		}
	}
}

func TestPayloadTemplatesCWE501(t *testing.T) {
	tpl := PayloadTemplates("CWE-501")
	if len(tpl) != 2 {
		t.Fatalf("CWE-501 templates = %d, want 2 (benign + token)", len(tpl))
	}
	if tpl[0].ID != "cwe501-benign" {
		t.Fatalf("first CWE-501 template = %s, want cwe501-benign (baseline)", tpl[0].ID)
	}
	tok := TaintToken()
	got := PayloadsForFinding("CWE-501", tok)
	if len(got) != 2 {
		t.Fatalf("PayloadsForFinding(CWE-501) = %d, want 2", len(got))
	}
	if !strings.Contains(got[1].Value, tok) {
		t.Fatalf("token variant %q missing token %q", got[1].Value, tok)
	}
	if strings.Contains(got[0].Value, tok) {
		t.Fatalf("benign baseline %q must not carry the token", got[0].Value)
	}
	if got[0].RepeatCount != 1 || got[1].RepeatCount != 1 {
		t.Fatalf("RepeatCount default not applied: %+v", got)
	}
}
