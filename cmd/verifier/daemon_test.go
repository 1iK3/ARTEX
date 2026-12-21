package main

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/verifier"
)

func validPlan() *verifier.Plan {
	return &verifier.Plan{
		ProtocolVersion: verifier.ProtocolVersion,
		RunID:           "run-1",
		FindingID:       7,
		TaskID:          3,
		CWE:             "CWE-78",
		Image:           verifier.ImageRef{Name: "verifier-testapp:latest", Digest: "abc123"},
		App: verifier.AppSpec{
			Command: []string{"java", "-jar", "/app/app.jar"},
			Port:    8080,
			Files:   map[string]string{"/app/app.jar": "/host/app.jar"},
		},
		Entry: verifier.EntrySpec{Method: "GET", Path: "/exec", TaintPosition: "query", QueryParam: "cmd"},
		Payloads: []verifier.Payload{
			{ID: "p1", Value: "; id #vt123"},
			{ID: "p2", Value: "$(id) #vt123"},
		},
		Probe:  verifier.ProbeSpec{AgentSHA256: "deadbeef", AgentPathOnHost: "/opt/agent.jar"},
		Token:  "vt123",
		Budget: verifier.Budget{TimeoutNS: 60 * time.Second, MemoryMB: 512, CPUs: 1},
	}
}

func allow() map[string]AllowlistEntry {
	return map[string]AllowlistEntry{
		"verifier-testapp:latest": {Name: "verifier-testapp:latest", Digest: "abc123"},
	}
}

func TestValidatePlanAppliesDefaults(t *testing.T) {
	p := validPlan()
	if err := validatePlan(p, allow()); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if p.App.ReadyTimeout != defaultReadyTimeout || p.Egress.SinkPort != defaultSinkPort {
		t.Fatalf("defaults not applied: ready=%v sink=%d", p.App.ReadyTimeout, p.Egress.SinkPort)
	}
	if p.Probe.AgentPathInContainer != "/opt/verifier-agent.jar" {
		t.Fatalf("agent container path: %q", p.Probe.AgentPathInContainer)
	}
}

func TestValidatePlanRejects(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*verifier.Plan) *verifier.Plan
	}{
		{"nil", func(*verifier.Plan) *verifier.Plan { return nil }},
		{"protocol", func(p *verifier.Plan) *verifier.Plan { p.ProtocolVersion = 99; return p }},
		{"run-id", func(p *verifier.Plan) *verifier.Plan { p.RunID = ""; return p }},
		{"ids", func(p *verifier.Plan) *verifier.Plan { p.FindingID = 0; return p }},
		{"cwe", func(p *verifier.Plan) *verifier.Plan { p.CWE = "CWE-9999"; return p }},
		{"image", func(p *verifier.Plan) *verifier.Plan { p.Image.Name = "evil:latest"; return p }},
		{"digest", func(p *verifier.Plan) *verifier.Plan { p.Image.Digest = "other"; return p }},
		{"port", func(p *verifier.Plan) *verifier.Plan { p.App.Port = 0; return p }},
		{"command", func(p *verifier.Plan) *verifier.Plan { p.App.Command = nil; return p }},
		{"payloads", func(p *verifier.Plan) *verifier.Plan { p.Payloads = nil; return p }},
		{"too-many", func(p *verifier.Plan) *verifier.Plan {
			p.Payloads = make([]verifier.Payload, 9)
			for i := range p.Payloads {
				p.Payloads[i] = verifier.Payload{ID: fmt.Sprint(i), Value: "x"}
			}
			return p
		}},
		{"agent", func(p *verifier.Plan) *verifier.Plan { p.Probe = verifier.ProbeSpec{}; return p }},
		{"token", func(p *verifier.Plan) *verifier.Plan { p.Token = ""; return p }},
		{"payload-value", func(p *verifier.Plan) *verifier.Plan { p.Payloads[0].Value = ""; return p }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := validatePlan(tc.mut(validPlan()), allow()); err == nil {
				t.Fatalf("expected error")
			}
		})
	}
}

func TestBuildReplayRequestBaselineVsVariant(t *testing.T) {
	e := verifier.EntrySpec{Method: "GET", Path: "/exec", TaintPosition: "query", QueryParam: "cmd", TaintHeader: "X-Tok"}
	base := "http://10.0.0.2:8080"
	req, err := buildReplayRequest(base, e, nil, "vt9")
	if err != nil {
		t.Fatalf("baseline: %v", err)
	}
	if req.URL.RawQuery != "" {
		t.Fatalf("baseline must not inject: %q", req.URL.RawQuery)
	}
	if req.Header.Get("X-Tok") != "" {
		t.Fatalf("baseline must not carry taint header")
	}
	req, err = buildReplayRequest(base, e, &verifier.Payload{ID: "p", Value: "; id #vt9"}, "vt9")
	if err != nil {
		t.Fatalf("variant: %v", err)
	}
	if !strings.Contains(req.URL.RawQuery, "cmd=") || !strings.Contains(req.URL.RawQuery, "vt9") {
		t.Fatalf("variant query not injected: %q", req.URL.RawQuery)
	}
	if req.Header.Get("X-Tok") != "vt9" {
		t.Fatalf("taint header missing")
	}
}

func TestBuildReplayRequestBodyAndHeaderInjection(t *testing.T) {
	e := verifier.EntrySpec{Method: "POST", Path: "/merge", TaintPosition: "body", BodyTemplate: `{"x":"$PAYLOAD"}`}
	req, err := buildReplayRequest("http://h:1", e, &verifier.Payload{ID: "p", Value: `{"__proto__":{"a":1}}`}, "tok")
	if err != nil {
		t.Fatalf("body: %v", err)
	}
	b := io_ReadAll(req)
	if !strings.Contains(b, "__proto__") {
		t.Fatalf("body not injected: %q", b)
	}
	e2 := verifier.EntrySpec{Method: "GET", Path: "/x", TaintPosition: "header:X-Input"}
	req2, _ := buildReplayRequest("http://h:1", e2, &verifier.Payload{ID: "p", Value: "evil"}, "tok")
	if req2.Header.Get("X-Input") != "evil" {
		t.Fatalf("header injection missing")
	}
}

func TestReadTraceFileAndMarkToken(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "traces.jsonl")
	lines := []string{
		`{"ts_ms":1,"thread":"t1","sink":"UNIXProcess.forkAndExec","params":["bash","-c","id #vt9"],"language":"java"}`,
		`{"ts_ms":2,"thread":"t2","sink":"FileInputStream.init","params":["/etc/passwd"],"language":"java"}`,
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	traces, err := readTraceFile(path, 1024)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(traces) != 2 {
		t.Fatalf("want 2 traces, got %d", len(traces))
	}
	markHasToken(traces, "vt9")
	if !traces[0].HasToken || traces[1].HasToken {
		t.Fatalf("token marking wrong: %+v", traces)
	}
}

func TestCommandHashStableAndSensitive(t *testing.T) {
	p1 := validPlan()
	p2 := validPlan()
	if planCommandHash(p1) != planCommandHash(p2) {
		t.Fatalf("command hash not stable")
	}
	p2.Payloads[0].Value = "changed"
	if planCommandHash(p1) == planCommandHash(p2) {
		t.Fatalf("command hash should change with payload")
	}
}

func TestEgressSinkRecordsAndDenies(t *testing.T) {
	s := newEgressSink(0) // 0 → pick free port
	if err := s.start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer s.close()
	port := s.ln.Addr().(*net.TCPAddr).Port
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "GET /ssrf HTTP/1.1\r\nHost: x\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("sink should deny (403), got %d", resp.StatusCode)
	}
	recs := s.records()
	if len(recs) != 1 || recs[0].Action != "denied" || !strings.Contains(recs[0].Target, "/ssrf") {
		t.Fatalf("egress record wrong: %+v", recs)
	}
}

func TestAllowlistIndexCaseInsensitive(t *testing.T) {
	m := Config{Allowlist: []AllowlistEntry{{Name: "Img:Tag"}}}.allowlistIndex()
	if _, ok := m["img:tag"]; !ok {
		t.Fatalf("allowlist must match case-insensitively")
	}
}

// replayRequest against a local httptest server (no docker).
func TestReplayRequestEndToEnd(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "cmd=%s", r.URL.Query().Get("cmd"))
	}))
	defer srv.Close()
	rec, err := replayRequest(&http.Client{}, srv.URL, verifier.EntrySpec{Method: "GET", Path: "/exec", TaintPosition: "query", QueryParam: "cmd"}, &verifier.Payload{ID: "p", Value: "; id"}, "tok")
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if rec.Status != 200 || !strings.Contains(rec.BodyPrefix, "; id") {
		t.Fatalf("unexpected record: %+v", rec)
	}
}

func io_ReadAll(req *http.Request) string {
	b, _ := io_readAll(req.Body)
	return string(b)
}

func io_readAll(r interface{ Read([]byte) (int, error) }) ([]byte, error) {
	var out []byte
	buf := make([]byte, 512)
	for {
		n, err := r.Read(buf)
		out = append(out, buf[:n]...)
		if err != nil {
			return out, nil
		}
	}
}
