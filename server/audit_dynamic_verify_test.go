package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/audit"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/verifier"
)

const dynvJavaConfig = `{"source_type":"local","local_path":"/workspaces/java-resource","depth":"quick","dynamic_verify":{"enabled":true,"languages":["java"],"max_findings":5,"budget":{"timeout_s":60,"memory_mb":1024},"app":{"jar":"/tmp/testapp.jar","port":8788}}}`

func dynvFinding(taskID int64, cwe, path string, verification string) *db.DBFinding {
	return &db.DBFinding{
		ID:           101,
		TaskID:       &taskID,
		CWEID:        cwe,
		CodePath:     path,
		CodeLine:     17,
		Confidence:   0.8,
		Verification: verification,
	}
}

// writeDeriveFixture writes a Java source that derivation would turn into a
// replay entry (route /derived, POST, query source "vector").
func writeDeriveFixture(t *testing.T, dir string) {
	t.Helper()
	src := `package com.example;
import java.io.*;
import javax.servlet.*;
import javax.servlet.http.*;
@WebServlet("/derived")
public class BenchmarkTest00001 extends HttpServlet {
  public void doPost(HttpServletRequest request, HttpServletResponse response) {
    String vector = request.getParameter("vector");
    File f = new File(vector);
  }
}
`
	if err := os.WriteFile(filepath.Join(dir, "BenchmarkTest00001.java"), []byte(src), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
}

func TestBuildVerificationPlanEntryOverride(t *testing.T) {
	dir := t.TempDir()
	writeDeriveFixture(t, dir)
	cfg := `{"source_type":"local","local_path":` + strconv.Quote(filepath.ToSlash(dir)) + `,"depth":"quick","dynamic_verify":{"enabled":true,"languages":["java"],"max_findings":5,"budget":{"timeout_s":60,"memory_mb":1024},"app":{"jar":"/tmp/testapp.jar","port":8788},"entries":{"CWE-22":{"path":"/configured","query_param":"filepath"}}}}`
	taskID := int64(9)
	override := &audit.DynamicVerifyEntryConfig{
		Method:        "POST",
		Path:          "/pathtraver-00/BenchmarkTest00001",
		TaintPosition: "cookie:BenchmarkTest00001",
		Encode:        "url",
	}
	// Override must win over the configured task entry AND over the derived
	// entry the fixture file would produce.
	plan, _, err := buildVerificationPlan(taskID, dynvFinding(taskID, "CWE-22", "BenchmarkTest00001.java", "candidate"), json.RawMessage(cfg), override)
	if err != nil {
		t.Fatalf("buildVerificationPlan: %v", err)
	}
	if plan.Entry.Method != "POST" || plan.Entry.Path != "/pathtraver-00/BenchmarkTest00001" || plan.Entry.TaintPosition != "cookie:BenchmarkTest00001" {
		t.Errorf("entry = %+v, want the override", plan.Entry)
	}
	if plan.Entry.Headers["Cookie"] != "" {
		t.Errorf("cookie injection must use taint_position, not a literal header: %+v", plan.Entry.Headers)
	}
	for i, p := range plan.Payloads {
		if p.Encode != "url" {
			t.Errorf("payloads[%d].Encode = %q, want url (propagated from entry)", i, p.Encode)
		}
	}
	found := false
	for _, n := range plan.Notes {
		if strings.Contains(n, "覆写生效") {
			found = true
		}
	}
	if !found {
		t.Errorf("notes = %v, want an override note", plan.Notes)
	}
}

func TestResolveDynamicVerifyEntryPrecedence(t *testing.T) {
	dir := t.TempDir()
	writeDeriveFixture(t, dir)
	dv := &audit.DynamicVerifyConfig{
		Enabled: true,
		App:     &audit.DynamicVerifyApp{Jar: "/tmp/app.jar", Port: 8788},
		Entries: map[string]*audit.DynamicVerifyEntryConfig{
			"CWE-22": {Method: "GET", Path: "/configured", QueryParam: "filepath"},
		},
	}
	cfg := &audit.Config{LocalPath: filepath.ToSlash(dir)}
	finding := dynvFinding(9, "CWE-22", "BenchmarkTest00001.java", "candidate")

	// Task-level entry wins over derivation.
	entry, note, err := resolveDynamicVerifyEntry(finding, dv, cfg, nil)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if entry.Path != "/configured" || note != "" {
		t.Errorf("task entry precedence: entry=%+v note=%q", entry, note)
	}

	// No task entry → derivation kicks in.
	dv2 := &audit.DynamicVerifyConfig{
		Enabled: true,
		App:     &audit.DynamicVerifyApp{Jar: "/tmp/app.jar", Port: 8788},
	}
	entry, note, err = resolveDynamicVerifyEntry(finding, dv2, cfg, nil)
	if err != nil {
		t.Fatalf("resolve (derive): %v", err)
	}
	if entry.Path != "/derived" || entry.Method != "POST" || entry.QueryParam != "vector" {
		t.Errorf("derived entry = %+v", entry)
	}
	if !strings.Contains(note, "自动推导") {
		t.Errorf("note = %q, want derivation note", note)
	}

	// Derivation is skipped when the source file is unavailable.
	entry, _, err = resolveDynamicVerifyEntry(dynvFinding(9, "CWE-22", "Missing.java", "candidate"), dv2, cfg, nil)
	if err != nil {
		t.Fatalf("resolve (missing file): %v", err)
	}
	if entry.Path == "/derived" {
		t.Errorf("derivation must not fire for missing files")
	}
}

func TestValidateRequestEntry(t *testing.T) {
	good := &audit.DynamicVerifyEntryConfig{Path: "/benchmark/Test", Method: "post", TaintPosition: "cookie:X", Encode: "URL"}
	if err := validateRequestEntry(good); err != nil {
		t.Fatalf("valid override rejected: %v", err)
	}
	bad := []*audit.DynamicVerifyEntryConfig{
		{Path: "no-slash"},
		{Path: "/a", TaintPosition: "bodyish"},
		{Path: "/a", Encode: "base64"},
		{Path: "/a", Headers: map[string]string{"X-A": "v\r\nX: y"}}, // interior CRLF
	}
	for _, e := range bad {
		if err := validateRequestEntry(e); err == nil {
			t.Errorf("override %+v accepted, want error", e)
		}
	}
	if err := validateRequestEntry(nil); err == nil {
		t.Errorf("nil override accepted, want error")
	}
}

func TestBuildVerificationPlanEntriesOverride(t *testing.T) {
	cfg := `{"source_type":"local","local_path":"/workspaces/java-sec-code","depth":"quick","dynamic_verify":{"enabled":true,"languages":["java"],"max_findings":5,"budget":{"timeout_s":120,"memory_mb":2048,"cpus":2},"app":{"jar":"/tmp/java-sec-code.jar","port":8788,"ready_timeout_s":300,"command":["/opt/jdk8/bin/java","-jar","/app/testapp.jar","--server.port=8788"],"files":{"/app/jsc-extra.properties":"/tmp/jsc-extra.properties"}},"entries":{"CWE-78":{"path":"/rce/runtime/exec","query_param":"cmd"},"CWE-22":{"path":"/path_traversal/vul","query_param":"filepath"},"CWE-918":{"path":"/ssrf/urlConnection/vuln","query_param":"url"}}}}`
	taskID := int64(9)
	plan, dv, err := buildVerificationPlan(taskID, dynvFinding(taskID, "CWE-78", "CommandController.java", "candidate"), json.RawMessage(cfg), nil)
	if err != nil {
		t.Fatalf("buildVerificationPlan: %v", err)
	}
	if plan.App.Command[0] != "/opt/jdk8/bin/java" {
		t.Errorf("command[0] = %q, want JDK8 path", plan.App.Command[0])
	}
	if plan.App.Files["/app/jsc-extra.properties"] != "/tmp/jsc-extra.properties" {
		t.Errorf("extra file mount = %v", plan.App.Files)
	}
	// real-app knobs: the CPU budget and the readiness timeout are plan
	// fields, not hardcoded — verification of a full application needs both.
	if plan.Budget.CPUs != 2 || plan.Budget.TimeoutNS != 120*time.Second || plan.Budget.MemoryMB != 2048 {
		t.Errorf("budget = %+v", plan.Budget)
	}
	if plan.App.ReadyTimeout != 300*time.Second {
		t.Errorf("ready timeout = %v, want 300s", plan.App.ReadyTimeout)
	}
	if plan.Entry.Path != "/rce/runtime/exec" || plan.Entry.QueryParam != "cmd" ||
		plan.Entry.Method != "GET" || plan.Entry.TaintPosition != "query" {
		t.Errorf("CWE-78 entry = %+v", plan.Entry)
	}
	// empty override fields fall back to built-in values
	plan2, _, err := buildVerificationPlan(taskID, dynvFinding(taskID, "CWE-22", "PathTraversal.java", "candidate"), json.RawMessage(cfg), nil)
	if err != nil {
		t.Fatalf("plan2: %v", err)
	}
	if plan2.Entry.Path != "/path_traversal/vul" || plan2.Entry.QueryParam != "filepath" {
		t.Errorf("CWE-22 entry = %+v", plan2.Entry)
	}
	if e := dv.Entries["CWE-78"]; e == nil || e.Method != "GET" || e.Path != "/rce/runtime/exec" {
		t.Errorf("normalized override = %+v", e)
	}
	// a CWE without payload support stays unsupported regardless of entries
	_, _, err = buildVerificationPlan(taskID, dynvFinding(taskID, "CWE-441", "Other.java", "candidate"), json.RawMessage(cfg), nil)
	if err == nil || !strings.Contains(err.Error(), "尚无载荷模板") {
		t.Errorf("CWE-441: err = %v", err)
	}
}

// TestBuildVerificationPlanContentType covers M2-2: body-carrying entries
// map their content type into the replay headers (the daemon replays
// EntrySpec.Headers verbatim), and the JSON / multipart payload families are
// wired for CWE-502 / CWE-434.
func TestBuildVerificationPlanContentType(t *testing.T) {
	cfg := `{"source_type":"local","local_path":"/workspaces/java-sec-code","depth":"quick","dynamic_verify":{"enabled":true,"languages":["java"],"max_findings":5,"app":{"jar":"/tmp/java-sec-code.jar","port":8788},"entries":{"CWE-502":{"path":"/fastjson/deserialize","body_template":"$PAYLOAD","content_type":"application/json"},"CWE-434":{"path":"/upload","body_template":"$PAYLOAD","content_type":"multipart/form-data; boundary=ArtexBoundary"}}}}`
	taskID := int64(9)

	plan, _, err := buildVerificationPlan(taskID, dynvFinding(taskID, "CWE-502", "Fastjson.java", "candidate"), json.RawMessage(cfg), nil)
	if err != nil {
		t.Fatalf("CWE-502 plan: %v", err)
	}
	if plan.Entry.Headers["Content-Type"] != "application/json" {
		t.Errorf("CWE-502 content type = %q", plan.Entry.Headers["Content-Type"])
	}
	var tokJSON bool
	for _, p := range plan.Payloads {
		if p.ID == "cwe502-tok" && strings.Contains(p.Value, plan.Token) {
			tokJSON = true
		}
	}
	if !tokJSON {
		t.Errorf("CWE-502 payloads = %+v", plan.Payloads)
	}

	plan434, _, err := buildVerificationPlan(taskID, dynvFinding(taskID, "CWE-434", "FileUpload.java", "candidate"), json.RawMessage(cfg), nil)
	if err != nil {
		t.Fatalf("CWE-434 plan: %v", err)
	}
	if plan434.Entry.Headers["Content-Type"] != "multipart/form-data; boundary=ArtexBoundary" {
		t.Errorf("CWE-434 content type = %q", plan434.Entry.Headers["Content-Type"])
	}
	var tokUpload bool
	for _, p := range plan434.Payloads {
		if p.ID == "cwe434-tok" && strings.Contains(p.Value, "ArtexBoundary") && strings.Contains(p.Value, plan434.Token) {
			tokUpload = true
		}
	}
	if !tokUpload {
		t.Errorf("CWE-434 payloads = %+v", plan434.Payloads)
	}
}

// TestBuildVerificationPlanCookieAndHeaders verifies M5 taint sources: a
// cookie-carrying entry and a header-template entry both reach the daemon plan
// (taint_position + static headers with $PAYLOAD placeholders).
func TestBuildVerificationPlanCookieAndHeaders(t *testing.T) {
	cfg := `{"source_type":"local","local_path":"/workspaces/benchmark","depth":"quick","dynamic_verify":{"enabled":true,"languages":["java"],"max_findings":5,"app":{"jar":"/tmp/benchmark.war","port":8788},"entries":{"CWE-22":{"path":"/pathtraver-00/BenchmarkTest00001","taint_position":"cookie:BenchmarkTest00001"},"CWE-918":{"path":"/fetch","taint_position":"header:X-Target","headers":{"Authorization":"Bearer $PAYLOAD","X-Custom-Context":"$PAYLOAD"}}}}}`
	taskID := int64(9)

	plan, _, err := buildVerificationPlan(taskID, dynvFinding(taskID, "CWE-22", "BenchmarkTest00001.java", "candidate"), json.RawMessage(cfg), nil)
	if err != nil {
		t.Fatalf("CWE-22 cookie plan: %v", err)
	}
	if plan.Entry.TaintPosition != "cookie:BenchmarkTest00001" {
		t.Errorf("cookie taint position = %q", plan.Entry.TaintPosition)
	}
	if got := plan.Entry.Headers["Cookie"]; got != "" {
		t.Errorf("unexpected static Cookie header: %q", got)
	}

	plan918, _, err := buildVerificationPlan(taskID, dynvFinding(taskID, "CWE-918", "SSRF.java", "candidate"), json.RawMessage(cfg), nil)
	if err != nil {
		t.Fatalf("CWE-918 header plan: %v", err)
	}
	if plan918.Entry.TaintPosition != "header:X-Target" {
		t.Errorf("header taint position = %q", plan918.Entry.TaintPosition)
	}
	if got := plan918.Entry.Headers["Authorization"]; got != "Bearer $PAYLOAD" {
		t.Errorf("Authorization template = %q", got)
	}
	if got := plan918.Entry.Headers["X-Custom-Context"]; got != "$PAYLOAD" {
		t.Errorf("X-Custom-Context template = %q", got)
	}
}

// TestBuildVerificationPlanServices verifies M1 sidecar services are carried
// into the daemon plan with the readiness contract intact.
func TestBuildVerificationPlanServices(t *testing.T) {
	cfg := `{"source_type":"local","local_path":"/workspaces/java-sec-code","depth":"quick","dynamic_verify":{"enabled":true,"languages":["java"],"max_findings":5,"budget":{"timeout_s":120,"memory_mb":2048,"cpus":2},"app":{"jar":"/tmp/java-sec-code.jar","port":8788},"services":[{"name":"mysql-svc","image":"mysql:5.7","env":{"MYSQL_ROOT_PASSWORD":"root","MYSQL_DATABASE":"java_sec_code"},"files":{"/docker-entrypoint-initdb.d/seed.sql":"/tmp/seed.sql"},"ready_port":3306}]}}`
	taskID := int64(9)
	plan, dv, err := buildVerificationPlan(taskID, dynvFinding(taskID, "CWE-89", "SQLI.java", "candidate"), json.RawMessage(cfg), nil)
	if err != nil {
		t.Fatalf("buildVerificationPlan: %v", err)
	}
	if len(plan.Services) != 1 {
		t.Fatalf("services = %+v, want 1", plan.Services)
	}
	svc := plan.Services[0]
	if svc.Name != "mysql-svc" || svc.Image.Name != "mysql:5.7" {
		t.Errorf("service = %+v", svc)
	}
	if svc.Ready.Port != 3306 || svc.Ready.TimeoutNS != 120*time.Second {
		t.Errorf("ready = %+v, want port 3306 / 120s default", svc.Ready)
	}
	if svc.Env["MYSQL_ROOT_PASSWORD"] != "root" || svc.Files["/docker-entrypoint-initdb.d/seed.sql"] != "/tmp/seed.sql" {
		t.Errorf("env/files = %+v / %+v", svc.Env, svc.Files)
	}
	if len(dv.Services) != 1 || dv.Services[0].Name != "mysql-svc" {
		t.Errorf("normalized config services = %+v", dv.Services)
	}
	// no services: plan carries none, not an empty slice-ish surprise
	noSvc := `{"source_type":"local","local_path":"/workspaces/app","depth":"quick","dynamic_verify":{"enabled":true,"languages":["java"],"app":{"jar":"/tmp/app.jar","port":8788}}}`
	plan2, _, err := buildVerificationPlan(taskID, dynvFinding(taskID, "CWE-89", "SQLI.java", "candidate"), json.RawMessage(noSvc), nil)
	if err != nil {
		t.Fatalf("plan2: %v", err)
	}
	if len(plan2.Services) != 0 {
		t.Errorf("services without config = %+v", plan2.Services)
	}
}

func TestBuildVerificationPlan(t *testing.T) {
	taskID := int64(9)
	finding := dynvFinding(taskID, "CWE-22", "ResourceController.java", "candidate")
	plan, dv, err := buildVerificationPlan(taskID, finding, json.RawMessage(dynvJavaConfig), nil)
	if err != nil {
		t.Fatalf("buildVerificationPlan: %v", err)
	}
	if dv == nil || !dv.Enabled {
		t.Fatal("dv not enabled")
	}
	if plan.ProtocolVersion != verifier.ProtocolVersion {
		t.Errorf("protocol = %d", plan.ProtocolVersion)
	}
	if plan.Image.Name != audit.DefaultDynamicVerifyImage {
		t.Errorf("image = %q, want %q", plan.Image.Name, audit.DefaultDynamicVerifyImage)
	}
	if plan.FindingID != 101 || plan.TaskID != taskID || plan.CWE != "CWE-22" {
		t.Errorf("identity = %d/%d/%s", plan.FindingID, plan.TaskID, plan.CWE)
	}
	if plan.App.Port != 8788 || len(plan.App.Command) != 4 || plan.App.Command[0] != "java" {
		t.Errorf("app = %+v", plan.App)
	}
	if plan.App.Files[verifierAppJarContainer] != "/tmp/testapp.jar" {
		t.Errorf("app jar mount = %v", plan.App.Files)
	}
	if plan.Entry.Method != "GET" || plan.Entry.Path != "/read" ||
		plan.Entry.TaintPosition != "query" || plan.Entry.QueryParam != "file" {
		t.Errorf("entry = %+v", plan.Entry)
	}
	if len(plan.Payloads) == 0 {
		t.Fatal("no payloads")
	}
	tokenEmbedded := false
	for _, p := range plan.Payloads {
		if strings.Contains(p.Value, plan.Token) {
			tokenEmbedded = true
			break
		}
	}
	if !tokenEmbedded {
		t.Errorf("token %q not embedded in any payload (payloads=%v)", plan.Token, plan.Payloads)
	}
	if plan.Probe.AgentPathOnHost != audit.DefaultDynamicVerifyAgentJar {
		t.Errorf("agent = %q", plan.Probe.AgentPathOnHost)
	}
	if plan.Probe.AgentPathInContainer != "/opt/verifier-agent.jar" {
		t.Errorf("agent container path = %q", plan.Probe.AgentPathInContainer)
	}
	if plan.Probe.SinksTsvPathOnHost != "" {
		t.Errorf("sinks manifest should be unset by default, got %q", plan.Probe.SinksTsvPathOnHost)
	}
	if plan.Egress.SinkPort != 9394 {
		t.Errorf("egress sink port = %d", plan.Egress.SinkPort)
	}
	if plan.Budget.TimeoutNS != 60*time.Second || plan.Budget.MemoryMB != 1024 || plan.Budget.CPUs != 1 {
		t.Errorf("budget = %+v", plan.Budget)
	}
	if plan.App.ReadyTimeout != audit.DefaultDynamicVerifyReadyTimeoutS*time.Second {
		t.Errorf("default ready timeout = %v, want %ds", plan.App.ReadyTimeout, audit.DefaultDynamicVerifyReadyTimeoutS)
	}
	if !strings.HasPrefix(plan.RunID, "dynv-9-101-") {
		t.Errorf("run id = %q", plan.RunID)
	}
	if plan.Source.LocalPath != "/workspaces/java-resource" {
		t.Errorf("source = %+v", plan.Source)
	}
	if plan.Token == "" {
		t.Fatal("empty taint token")
	}
}

func TestBuildVerificationPlanErrors(t *testing.T) {
	taskID := int64(9)
	cases := []struct {
		name    string
		finding *db.DBFinding
		cfg     string
		want    string // substring of err
	}{
		{
			name:    "disabled",
			finding: dynvFinding(taskID, "CWE-22", "A.java", "candidate"),
			cfg:     `{"source_type":"local"}`,
			want:    "未启用 dynamic_verify",
		},
		{
			name:    "unsupported cwe",
			finding: dynvFinding(taskID, "CWE-999", "A.java", "candidate"),
			cfg:     dynvJavaConfig,
			want:    "CWE-999",
		},
		{
			name:    "refuted finding",
			finding: dynvFinding(taskID, "CWE-22", "A.java", audit.VerificationRefuted),
			cfg:     dynvJavaConfig,
			want:    "仅 unverified/candidate/confirmed",
		},
		{
			name:    "non-java path",
			finding: dynvFinding(taskID, "CWE-22", "app.py", "candidate"),
			cfg:     `{"source_type":"local","dynamic_verify":{"enabled":true,"app":{"jar":"/tmp/t.jar"}}}`,
			want:    "仅支持 Java",
		},
		{
			name:    "not owned",
			finding: dynvFinding(8, "CWE-22", "A.java", "candidate"),
			cfg:     dynvJavaConfig,
			want:    "不属于该任务",
		},
		{
			name:    "missing jar",
			finding: dynvFinding(taskID, "CWE-22", "A.java", "candidate"),
			cfg:     `{"source_type":"local","dynamic_verify":{"enabled":true,"languages":["java"]}}`,
			want:    "app.jar 未配置",
		},
		{
			name:    "malformed config",
			finding: dynvFinding(taskID, "CWE-22", "A.java", "candidate"),
			cfg:     `{`,
			want:    "解析 audit 配置失败",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := buildVerificationPlan(taskID, tc.finding, json.RawMessage(tc.cfg), nil)
			if err == nil {
				t.Fatal("want error, got nil")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %q, want substring %q", err.Error(), tc.want)
			}
		})
	}
}

func TestComputeDynamicVerdict(t *testing.T) {
	hit := []verifier.ProbeTrace{{Sink: "Runtime.exec", Params: []string{"x", "tok-1"}, HasToken: true}}
	same := []verifier.ResponseRecord{
		{PayloadID: "", Status: 200, BodyHash: "a"},
		{PayloadID: "v1", Status: 200, BodyHash: "a"},
	}
	diff := []verifier.ResponseRecord{
		{PayloadID: "", Status: 200, BodyHash: "a"},
		{PayloadID: "v1", Status: 500, BodyHash: "b"},
	}
	egress := []verifier.EgressRecord{{Target: "1.2.3.4:80", Action: "denied"}}
	noHit := []verifier.ProbeTrace{{Sink: "FileInputStream", Params: []string{"x"}}}

	cases := []struct {
		name string
		res  *verifier.RunResult
		want string
	}{
		{"nil result", nil, db.DynamicVerdictBlocked},
		{"daemon failed", &verifier.RunResult{Status: "failed", Error: "boom"}, db.DynamicVerdictBlocked},
		{"hit + response diff", &verifier.RunResult{Status: "completed", Traces: hit, Responses: diff}, db.DynamicVerdictConfirmed},
		{"hit + egress", &verifier.RunResult{Status: "completed", Traces: hit, Egress: egress}, db.DynamicVerdictConfirmed},
		{"hit only", &verifier.RunResult{Status: "completed", Traces: hit, Responses: same}, db.DynamicVerdictPartiallyConfirmed},
		{"no hit", &verifier.RunResult{Status: "completed", Traces: noHit, Responses: same}, db.DynamicVerdictNotReproduced},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			verdict, _, _ := computeDynamicVerdict(tc.res)
			if verdict != tc.want {
				t.Fatalf("verdict = %q, want %q", verdict, tc.want)
			}
		})
	}
}

func TestDynamicVerifyConfigForTask(t *testing.T) {
	task := &Task{ID: "9", AuditConfig: json.RawMessage(dynvJavaConfig)}
	dv, err := dynamicVerifyConfigForTask(task)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !dv.Enabled || dv.MaxFindings != 5 {
		t.Errorf("dv = %+v", dv)
	}

	task.AuditConfig = json.RawMessage(`{"source_type":"local"}`)
	if _, err := dynamicVerifyConfigForTask(task); err != errDynamicVerifyNotEnabled {
		t.Fatalf("err = %v, want errDynamicVerifyNotEnabled", err)
	}

	task.AuditConfig = json.RawMessage(`{`)
	if _, err := dynamicVerifyConfigForTask(task); err == nil {
		t.Fatal("want malformed-config error")
	}
}

func TestAuditPathInt64(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.SetPathValue("fid", "42")
	v, err := auditPathInt64(req, "fid")
	if err != nil || v != 42 {
		t.Fatalf("v=%d err=%v", v, err)
	}
	for _, bad := range []string{"0", "-1", "abc", ""} {
		req.SetPathValue("fid", bad)
		if _, err := auditPathInt64(req, "fid"); err == nil {
			t.Fatalf("value %q: want error", bad)
		}
	}
}

// TestDynamicVerifyRoutesRegistered exercises the real mux: the five routes must
// register without a pattern conflict and sit behind auth.
func TestDynamicVerifyRoutesRegistered(t *testing.T) {
	m := &Manager{tasks: map[string]*Task{"7": {ID: "7", Mode: db.TaskModePentest}}}
	s := &Server{m: m, engine: &Engine{}, jwtKey: []byte("dynv-route-test-key")}
	handler := s.Handler()

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/tasks/7/audit/findings/5/dynamic-verify"},
		{http.MethodPost, "/api/tasks/7/audit/findings/dynamic-verify-batch"},
		{http.MethodGet, "/api/tasks/7/audit/findings/dynamic-verify"},
		{http.MethodGet, "/api/tasks/7/audit/findings/dynamic-verify/3"},
		{http.MethodPost, "/api/tasks/7/audit/findings/dynamic-verify/3/rerun"},
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s without auth = %d, want 401", tc.method, tc.path, rec.Code)
		}
	}
}

// M7-2: the task-level entry carries taint_multi into the daemon plan.
func TestBuildVerificationPlanTaintMulti(t *testing.T) {
	cfg := `{"source_type":"local","local_path":"/workspaces/benchmark","depth":"quick","dynamic_verify":{"enabled":true,"languages":["java"],"max_findings":5,"app":{"jar":"/tmp/benchmark.war","port":8788},"entries":{"CWE-89":{"path":"/sqli/BenchmarkTest00014","taint_position":"query","query_param":"vector","taint_multi":true}}}}`
	taskID := int64(9)
	plan, _, err := buildVerificationPlan(taskID, dynvFinding(taskID, "CWE-89", "BenchmarkTest00014.java", "candidate"), json.RawMessage(cfg), nil)
	if err != nil {
		t.Fatalf("buildVerificationPlan: %v", err)
	}
	if !plan.Entry.TaintMulti {
		t.Errorf("Entry.TaintMulti = false, want true")
	}
	if plan.Entry.QueryParam != "vector" {
		t.Errorf("QueryParam = %q", plan.Entry.QueryParam)
	}
}

// M7-4: auto_appeal surfaces from the task config.
func TestDynamicVerifyConfigAutoAppeal(t *testing.T) {
	task := &Task{ID: "9", AuditConfig: json.RawMessage(`{"source_type":"local","local_path":"/w","depth":"quick","dynamic_verify":{"enabled":true,"languages":["java"],"max_findings":5,"auto_appeal":true}}`)}
	dv, err := dynamicVerifyConfigForTask(task)
	if err != nil {
		t.Fatalf("dynamicVerifyConfigForTask: %v", err)
	}
	if !dv.AutoAppeal {
		t.Errorf("AutoAppeal = false, want true")
	}
}

// M7-4: token echo evidence detection.
func TestDynamicResponsesEchoToken(t *testing.T) {
	if dynamicResponsesEchoToken(nil, "tok") {
		t.Errorf("nil responses must not echo")
	}
	if dynamicResponsesEchoToken([]verifier.ResponseRecord{{PayloadID: "a", TokenEcho: false}}, "tok") {
		t.Errorf("no echo flag must not report echo")
	}
	if !dynamicResponsesEchoToken([]verifier.ResponseRecord{{PayloadID: "", TokenEcho: false}, {PayloadID: "a", TokenEcho: true}}, "tok") {
		t.Errorf("echo flag must be detected")
	}
}
