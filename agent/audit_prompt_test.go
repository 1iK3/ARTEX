package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestRenderAuditIntentTaskIncludesAuditMethodology(t *testing.T) {
	intent := &db.Node{
		ID:      42,
		Payload: json.RawMessage(`{"title":"Decoder error contract","query_kind":"error_contract"}`),
	}

	prompt := renderAuditIntentTask(intent)
	for _, want := range []string{
		"审计方法论",
		"入口点和攻击者可控输入",
		"状态机与错误契约",
		"宏展开",
		"调用方契约",
		"重试循环",
		"固定大小缓冲",
		"反证",
	} {
		if !strings.Contains(prompt, want) {
			t.Errorf("audit worker prompt missing %q:\n%s", want, prompt)
		}
	}
}

func TestRenderAuditIntentTaskIncludesDeepDiveProtocol(t *testing.T) {
	intent := &db.Node{
		ID: 43,
		Payload: json.RawMessage(`{
			"title": "S4D deserialization",
			"query_kind": "code_audit",
			"audit": {
				"phase": "S4",
				"deep_dive": true,
				"site": {
					"language": "java",
					"cwe": "CWE-502",
					"path": "src/main/java/A.java",
					"line": 12,
					"symbol": "getResourceAsStream",
					"receiver": "ClassLoader",
					"sink_key": "k"
				},
				"seed_hypotheses": ["seed-java-deser-classchain"]
			}
		}`),
	}

	prompt := renderAuditIntentTask(intent)
	for _, want := range []string{
		"站点级深挖",
		"RESOURCE-NAME TRACE",
		"VERDICT",
		"src/main/java/A.java:12",
		"锚定",
		"seed-java-deser-classchain",
	} {
		if !strings.Contains(prompt, want) {
			t.Errorf("deep-dive worker prompt missing %q:\n%s", want, prompt)
		}
	}

	// Ordinary S4 intents must not pick up the deep-dive protocol.
	plain := &db.Node{
		ID:      44,
		Payload: json.RawMessage(`{"title":"S4 batch","query_kind":"code_audit","audit":{"phase":"S4"}}`),
	}
	if p := renderAuditIntentTask(plain); strings.Contains(p, "站点级深挖") {
		t.Errorf("plain intent got deep-dive protocol:\n%s", p)
	}
}
