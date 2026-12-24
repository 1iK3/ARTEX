package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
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

func TestBuildReplayRequestCookieAndHeaderTemplates(t *testing.T) {
	// Cookie-carrying entry: the payload replaces the named cookie value.
	e := verifier.EntrySpec{Method: "GET", Path: "/pathtraver-00/BenchmarkTest00001", TaintPosition: "cookie:BenchmarkTest00001"}
	req, err := buildReplayRequest("http://h:1", e, &verifier.Payload{ID: "p", Value: "../../../../etc/passwd"}, "vt9")
	if err != nil {
		t.Fatalf("cookie: %v", err)
	}
	if got := req.Header.Get("Cookie"); got != "BenchmarkTest00001=../../../../etc/passwd" {
		t.Fatalf("cookie injection = %q", got)
	}
	// Baseline must not carry the injection cookie.
	base, _ := buildReplayRequest("http://h:1", e, nil, "vt9")
	if got := base.Header.Get("Cookie"); got != "" {
		t.Fatalf("baseline cookie = %q, want none", got)
	}
	// A configured Cookie header is preserved and the taint cookie appended.
	e2 := verifier.EntrySpec{Method: "GET", Path: "/x", TaintPosition: "cookie:BenchmarkTest00001",
		Headers: map[string]string{"Cookie": "session=abc"}}
	req2, _ := buildReplayRequest("http://h:1", e2, &verifier.Payload{ID: "p", Value: "evil"}, "vt9")
	if got := req2.Header.Get("Cookie"); got != "session=abc; BenchmarkTest00001=evil" {
		t.Fatalf("cookie append = %q", got)
	}
	// Header templates: $PAYLOAD in any header value is substituted per payload
	// (business auth/context headers); static headers stay as configured.
	e3 := verifier.EntrySpec{Method: "GET", Path: "/x", TaintPosition: "query", QueryParam: "q",
		Headers: map[string]string{
			"Authorization":   "Bearer $PAYLOAD",
			"X-Forwarded-For": "$PAYLOAD",
			"X-Static":        "keep",
		}}
	req3, _ := buildReplayRequest("http://h:1", e3, &verifier.Payload{ID: "p", Value: "vt-123"}, "tok")
	if got := req3.Header.Get("Authorization"); got != "Bearer vt-123" {
		t.Fatalf("Authorization template = %q", got)
	}
	if got := req3.Header.Get("X-Forwarded-For"); got != "vt-123" {
		t.Fatalf("X-Forwarded-For template = %q", got)
	}
	if got := req3.Header.Get("X-Static"); got != "keep" {
		t.Fatalf("static header = %q", got)
	}
	// Baseline substitutes the payload placeholder with the empty string
	// rather than shipping a literal $PAYLOAD.
	req4, _ := buildReplayRequest("http://h:1", e3, nil, "tok")
	if got := req4.Header.Get("Authorization"); got != "Bearer " {
		t.Fatalf("baseline Authorization = %q", got)
	}
}

func TestBuildReplayRequestEncodeCookie(t *testing.T) {
	// M6-4: payload Encode="url" percent-encodes the value at non-query
	// injection points (cookie/header/body) — the app URL-decodes on arrival
	// and RFC 6265 cookie-octet would otherwise break "/" and "=".
	e := verifier.EntrySpec{Method: "GET", Path: "/pathtraver-00/BenchmarkTest00001", TaintPosition: "cookie:BenchmarkTest00001"}
	pl := &verifier.Payload{ID: "p", Value: "../../../../etc/passwd", Encode: "url"}
	req, err := buildReplayRequest("http://h:1", e, pl, "vt9")
	if err != nil {
		t.Fatalf("encode cookie: %v", err)
	}
	want := "BenchmarkTest00001=" + url.QueryEscape("../../../../etc/passwd")
	if got := req.Header.Get("Cookie"); got != want {
		t.Fatalf("encoded cookie = %q, want %q", got, want)
	}
	// Raw (no Encode) stays verbatim — back-compat.
	reqRaw, _ := buildReplayRequest("http://h:1", e, &verifier.Payload{ID: "p", Value: "../../../../etc/passwd"}, "vt9")
	if got := reqRaw.Header.Get("Cookie"); got != "BenchmarkTest00001=../../../../etc/passwd" {
		t.Fatalf("raw cookie = %q", got)
	}
	// Body templates encode too.
	eBody := verifier.EntrySpec{Method: "POST", Path: "/x", TaintPosition: "body", BodyTemplate: "vector=$PAYLOAD"}
	reqBody, _ := buildReplayRequest("http://h:1", eBody, &verifier.Payload{ID: "p", Value: "a b/c=d", Encode: "url"}, "vt9")
	body, _ := io.ReadAll(reqBody.Body)
	if got := string(body); got != "vector="+url.QueryEscape("a b/c=d") {
		t.Fatalf("encoded body = %q", got)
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

// TestReadTraceFileKeepsTail verifies that when the trace file exceeds the
// byte cap the reader keeps the TAIL of the file (replay-time evidence) and
// drops the head (boot noise), instead of truncating the evidence.
func TestReadTraceFileKeepsTail(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "traces.jsonl")
	var sb strings.Builder
	for i := 0; i < 4000; i++ {
		fmt.Fprintf(&sb, `{"ts_ms":%d,"thread":"boot","sink":"noise","params":["x"],"language":"java"}`+"\n", i)
	}
	sb.WriteString(`{"ts_ms":9000,"thread":"t1","sink":"Files.newInputStream","params":["/app/testfiles/vt-TOK123.conf","READ"],"language":"java"}` + "\n")
	if err := os.WriteFile(path, []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	// 1KB cap: file (~265KB) far exceeds it — the token trace must survive.
	traces, err := readTraceFile(path, 1)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(traces) == 0 {
		t.Fatalf("tail read returned nothing")
	}
	last := traces[len(traces)-1]
	if last.Sink != "Files.newInputStream" || !strings.Contains(last.Params[0], "TOK123") {
		t.Fatalf("evidence trace lost by cap truncation; last=%+v len=%d", last, len(traces))
	}
	markHasToken(traces, "TOK123")
	if !traces[len(traces)-1].HasToken {
		t.Fatalf("token not marked on kept tail trace")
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

// TestContainerRunArgsEntrypoint verifies the image entrypoint is skipped when
// the spec pins one, and that the plan command is shifted accordingly.
func TestContainerRunArgsEntrypoint(t *testing.T) {
	spec := &containerSpec{
		Name: "ctr-1", Network: "net-1", Image: "img:tag",
		EntryPoint: "java",
		Command:    []string{"-jar", "/app/testapp.jar", "8788"},
		Env:        map[string]string{"JAVA_TOOL_OPTIONS": "-javaagent:/opt/agent.jar"},
		MountsRO:   []string{"/host/app.jar:/app/testapp.jar:ro"},
		MountsRW:   []string{"/host/out:/verifier-out:rw"},
		MemoryMB:   1024, CPUs: 1, User: "65534:65534",
	}
	args := containerRunArgs(spec)
	if !slices.Contains(args, "--entrypoint") {
		t.Fatalf("args lack --entrypoint: %v", args)
	}
	ep := args[slices.Index(args, "--entrypoint")+1]
	if ep != "java" {
		t.Fatalf("entrypoint = %q, want java", ep)
	}
	if args[len(args)-4] != "img:tag" ||
		args[len(args)-3] != "-jar" || args[len(args)-2] != "/app/testapp.jar" || args[len(args)-1] != "8788" {
		t.Fatalf("image/command tail = %v", args[len(args)-4:])
	}
	if slices.Contains(args, "java") && slices.Index(args, "java") != slices.Index(args, "--entrypoint")+1 {
		t.Fatalf("bare java leaked into command: %v", args)
	}

	// No entrypoint: image default + full command.
	plain := containerRunArgs(&containerSpec{
		Name: "ctr-2", Network: "net-2", Image: "img:tag",
		Command: []string{"java", "-jar", "/app/app.jar"},
		Env:     map[string]string{}, MemoryMB: 512, CPUs: 0.5, User: "1000",
	})
	if slices.Contains(plain, "--entrypoint") {
		t.Fatalf("plain run must not pass --entrypoint: %v", plain)
	}
	if plain[len(plain)-3] != "java" || plain[len(plain)-2] != "-jar" {
		t.Fatalf("plain command tail = %v", plain[len(plain)-3:])
	}
}

// TestProbeMountsBootJar verifies the bootstrap helper jar is mounted next to
// the agent jar inside the container (the agent resolves verifier-boot.jar as
// a sibling; without it instrumented java.base calls fail at runtime). It also
// guards the sink-manifest mount: the TSV must NOT be embedded in the jar
// (JDK8 launchers abort -javaagent on jars with a large extra entry), so the
// daemon mounts it and points the agent at it via -Dartex.sinks.tsv.
func TestProbeMountsBootJar(t *testing.T) {
	mounts := probeMounts(verifier.ProbeSpec{
		AgentPathOnHost:      "/tmp/verifier-agent.jar",
		AgentPathInContainer: "/opt/verifier-agent.jar",
		AgentBootPathOnHost:  "/tmp/verifier-boot.jar",
	})
	if len(mounts) != 2 {
		t.Fatalf("mounts = %v, want 2", mounts)
	}
	if mounts[0] != "/tmp/verifier-agent.jar:/opt/verifier-agent.jar:ro" {
		t.Fatalf("agent mount = %q", mounts[0])
	}
	if mounts[1] != "/tmp/verifier-boot.jar:/opt/verifier-boot.jar:ro" {
		t.Fatalf("boot mount = %q", mounts[1])
	}
	// No boot jar configured: only the agent mount.
	only := probeMounts(verifier.ProbeSpec{AgentPathOnHost: "/a.jar", AgentPathInContainer: "/opt/a.jar"})
	if len(only) != 1 {
		t.Fatalf("mounts without boot jar = %v", only)
	}
}

// TestProbeSinksTsvMount verifies the rule-derived sink manifest is mounted
// read-only and referenced from JAVA_TOOL_OPTIONS (never embedded in the jar).
func TestProbeSinksTsvMount(t *testing.T) {
	p := verifier.ProbeSpec{
		AgentPathOnHost:      "/tmp/verifier-agent.jar",
		AgentPathInContainer: "/opt/verifier-agent.jar",
		SinksTsvPathOnHost:   "/tmp/verifier-sinks.tsv",
	}
	mounts := probeMounts(p)
	if len(mounts) != 2 {
		t.Fatalf("mounts = %v, want 2", mounts)
	}
	if mounts[1] != "/tmp/verifier-sinks.tsv:/opt/verifier-sinks.tsv:ro" {
		t.Fatalf("sinks mount = %q", mounts[1])
	}
	if got, want := probeJavaOpts(p), "-javaagent:/opt/verifier-agent.jar= -Dartex.sinks.tsv=/opt/verifier-sinks.tsv"; got != want {
		t.Fatalf("java opts = %q, want %q", got, want)
	}
	// Without a manifest the opts carry only the agent jar (bootstrap table).
	if got, want := probeJavaOpts(verifier.ProbeSpec{AgentPathInContainer: "/opt/verifier-agent.jar"}), "-javaagent:/opt/verifier-agent.jar="; got != want {
		t.Fatalf("java opts without manifest = %q, want %q", got, want)
	}
}

// TestAppFileMountsDirection guards the container->host direction of
// AppSpec.Files: docker binds host:container, so the host path must come
// first (regression: reversed mounts made the app jar vanish in the E2E).
func TestAppFileMountsDirection(t *testing.T) {
	files := map[string]string{
		"/app/testapp.jar": "/host/app.jar",
		"/app/upload":      "/srv/uploads",
	}
	mounts := appFileMounts(files)
	if len(mounts) != 2 {
		t.Fatalf("mounts = %v, want 2", mounts)
	}
	for _, m := range mounts {
		// host:container:ro
		parts := strings.Split(m, ":")
		if len(parts) != 3 || parts[2] != "ro" {
			t.Fatalf("malformed mount %q", m)
		}
		host, ctr := parts[0], parts[1]
		if files[ctr] != host {
			t.Fatalf("mount %q: container %q must map to host %q, got %q", m, ctr, files[ctr], host)
		}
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

func TestWaitHealthAcceptsNon2xx(t *testing.T) {
	// Spring Boot actuator /health answers 503 while a dependency is DOWN —
	// that is exactly the state we want to probe, so any HTTP response must
	// count as ready.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprint(w, `{"status":"DOWN"}`)
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := waitHealth(ctx, srv.URL, "/health"); err != nil {
		t.Fatalf("waitHealth on 503 endpoint: %v", err)
	}
}

func TestWaitHealthTimesOutOnSilence(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// accept but never respond
		<-r.Context().Done()
	}))
	base := srv.URL
	srv.Close() // nothing listening anymore
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	if err := waitHealth(ctx, base, "/health"); err == nil {
		t.Fatal("expected error for unreachable app")
	}
	if time.Since(start) < 4*time.Second {
		t.Fatalf("expected near-timeout wait, got %v", time.Since(start))
	}
}

// TestContainerRunArgsServiceVariants pins the hardening split between app
// containers (read-only + cap-drop + nobody) and trusted sidecars (keep
// entrypoint/caps; extra tmpfs only when configured).
func TestContainerRunArgsServiceVariants(t *testing.T) {
	app := containerRunArgs(&containerSpec{
		Name: "app", Network: "n", Image: "img:tag",
		Command:  []string{"java", "-jar", "/app/app.jar"},
		MountsRO: []string{"/a:/a:ro"},
		MemoryMB: 1024, CPUs: 1, User: "65534:65534",
		ReadOnly: true, CapDropAll: true,
	})
	for _, want := range []string{"--read-only", "--cap-drop=ALL", "--user", "65534:65534", "--security-opt", "no-new-privileges"} {
		if !slices.Contains(app, want) {
			t.Fatalf("app args lack %q: %v", want, app)
		}
	}

	svc := containerRunArgs(&containerSpec{
		Name: "mysql-svc", Network: "n", Image: "mysql:5.7",
		Env:      map[string]string{"MYSQL_ROOT_PASSWORD": "root"},
		MemoryMB: 512, CPUs: 0.5,
		Tmpfs: []string{"/var/lib/mysql"},
	})
	for _, forbidden := range []string{"--read-only", "--cap-drop=ALL", "--user", "--entrypoint"} {
		if slices.Contains(svc, forbidden) {
			t.Fatalf("service args must not contain %q: %v", forbidden, svc)
		}
	}
	if !slices.Contains(svc, "--tmpfs") || svc[slices.Index(svc, "--tmpfs")+1] != "/var/lib/mysql" {
		t.Fatalf("service args lack configured tmpfs: %v", svc)
	}
	if svc[len(svc)-1] != "mysql:5.7" {
		t.Fatalf("service image tail = %v", svc[len(svc)-3:])
	}
}

// TestWaitTCP verifies the sidecar readiness probe: an accepting listener
// succeeds, a silent port fails when the context expires.
func TestWaitTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := waitTCP(ctx, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port); err != nil {
		t.Fatalf("waitTCP on open listener: %v", err)
	}

	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	start := time.Now()
	if err := waitTCP(ctx2, "127.0.0.1", 1); err == nil {
		t.Fatal("expected timeout on closed port")
	}
	if time.Since(start) < 1900*time.Millisecond {
		t.Fatalf("expected near-timeout wait, got %v", time.Since(start))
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

// M7-1: egress-sink port pool hands out distinct ports and frees them.
func TestSinkPortPool(t *testing.T) {
	s := &server{cfg: Config{SinkPort: 9394, MaxParallel: 2}, portInUse: make([]bool, 2)}
	p1, r1 := s.takeSinkPort()
	p2, r2 := s.takeSinkPort()
	if p1 != 9394 || p2 != 9395 {
		t.Fatalf("expected 9394,9395 got %d,%d", p1, p2)
	}
	if p3, _ := s.takeSinkPort(); p3 != -1 {
		t.Fatalf("expected pool exhaustion, got %d", p3)
	}
	r1()
	if p4, _ := s.takeSinkPort(); p4 != 9394 {
		t.Fatalf("expected reuse of freed port, got %d", p4)
	}
	r2()
}

// M7-1: payload templates targeting :9394/ are rebound to the slot port.
func TestRebindSinkPortPayloads(t *testing.T) {
	p := &verifier.Plan{Payloads: []verifier.Payload{
		{ID: "a", Value: "http://127.0.0.1:9394/denied?x=vt1"},
		{ID: "b", Value: "http://127.0.0.1:9394/denied?x=vt2"},
		{ID: "c", Value: "plain"},
	}}
	rebindSinkPortPayloads(p, 9396)
	if got := p.Payloads[0].Value; got != "http://127.0.0.1:9396/denied?x=vt1" {
		t.Fatalf("payload0: %q", got)
	}
	if got := p.Payloads[1].Value; got != "http://127.0.0.1:9396/denied?x=vt2" {
		t.Fatalf("payload1: %q", got)
	}
	if got := p.Payloads[2].Value; got != "plain" {
		t.Fatalf("payload2 must be untouched: %q", got)
	}
}

// M7-2: multi-value injection — the payload repeats under the same name so
// any index a getParameterValues/getHeaders consumer reads carries the taint.
func TestBuildReplayRequestMulti(t *testing.T) {
	base := "http://127.0.0.1:1"

	// query: x=<payload>&x=<payload>
	req, err := buildReplayRequest(base, verifier.EntrySpec{
		Method: "GET", Path: "/v", TaintPosition: "query", QueryParam: "x", TaintMulti: true,
	}, &verifier.Payload{ID: "p", Value: "' OR 1=1 --"}, "tok")
	if err != nil {
		t.Fatal(err)
	}
	if got := req.URL.RawQuery; got != "x=%27+OR+1%3D1+--&x=%27+OR+1%3D1+--" {
		t.Fatalf("query multi: %q", got)
	}

	// header: two identical payload values
	req2, err := buildReplayRequest(base, verifier.EntrySpec{
		Method: "GET", Path: "/v", TaintPosition: "header:X-Multi", TaintMulti: true,
	}, &verifier.Payload{ID: "p", Value: "v2"}, "tok")
	if err != nil {
		t.Fatal(err)
	}
	vals := req2.Header.Values("X-Multi")
	if len(vals) != 2 || vals[0] != "v2" || vals[1] != "v2" {
		t.Fatalf("header multi: %v", vals)
	}

	// cookie: name=<payload>; name=<payload>
	req3, err := buildReplayRequest(base, verifier.EntrySpec{
		Method: "GET", Path: "/v", TaintPosition: "cookie:ck", TaintMulti: true,
	}, &verifier.Payload{ID: "p", Value: "v3"}, "tok")
	if err != nil {
		t.Fatal(err)
	}
	if got := req3.Header.Get("Cookie"); got != "ck=v3; ck=v3" {
		t.Fatalf("cookie multi: %q", got)
	}

	// single-value cookie path unchanged (regression)
	req4, err := buildReplayRequest(base, verifier.EntrySpec{
		Method: "GET", Path: "/v", TaintPosition: "cookie:ck",
	}, &verifier.Payload{ID: "p", Value: "v4"}, "tok")
	if err != nil {
		t.Fatal(err)
	}
	if got := req4.Header.Get("Cookie"); got != "ck=v4" {
		t.Fatalf("cookie single: %q", got)
	}
}
