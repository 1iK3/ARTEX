package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/verifier"
)

// containerSpec is the docker run surface (argv-only).
type containerSpec struct {
	Name       string
	Network    string
	Image      string
	EntryPoint string // non-empty: image entrypoint is skipped, process is spec.Command
	Command    []string
	Env        map[string]string
	MountsRO   []string // host:container:ro
	MountsRW   []string // host:container:rw
	Tmpfs      []string // extra --tmpfs specs (read-only containers)
	MemoryMB   int64
	CPUs       float64
	User       string
	ReadOnly   bool // --read-only + default /tmp tmpfs (app containers)
	CapDropAll bool // --cap-drop=ALL (app containers; services keep NO_NEW_PRIVS only)
}

// probeMounts returns the read-only mounts for the agent jar plus its
// bootstrap helper. The agent resolves verifier-boot.jar next to its own jar,
// so the helper is mounted in the same container directory. The rule-derived
// sink manifest (verifier-sinks.tsv) is mounted the same way and the agent is
// pointed at it via -Dartex.sinks.tsv (JDK8 launchers abort -javaagent when
// the jar embeds a large extra entry).
func probeMounts(p verifier.ProbeSpec) []string {
	mounts := []string{p.AgentPathOnHost + ":" + p.AgentPathInContainer + ":ro"}
	if p.AgentBootPathOnHost != "" {
		// Container paths are always POSIX, even when the daemon runs on
		// Windows (filepath would emit backslashes into the -v argument).
		bootInContainer := path.Join(path.Dir(p.AgentPathInContainer), "verifier-boot.jar")
		mounts = append(mounts, p.AgentBootPathOnHost+":"+bootInContainer+":ro")
	}
	if p.SinksTsvPathOnHost != "" {
		ctr := p.SinksTsvPathInContainer
		if ctr == "" {
			ctr = "/opt/verifier-sinks.tsv"
		}
		mounts = append(mounts, p.SinksTsvPathOnHost+":"+ctr+":ro")
	}
	return mounts
}

// probeJavaOpts returns JAVA_TOOL_OPTIONS for the app container: the agent jar
// plus any pointer the agent needs to find its sink manifest.
func probeJavaOpts(p verifier.ProbeSpec) string {
	opts := "-javaagent:" + p.AgentPathInContainer + "=" + p.Opts
	if p.SinksTsvPathOnHost != "" {
		ctr := p.SinksTsvPathInContainer
		if ctr == "" {
			ctr = "/opt/verifier-sinks.tsv"
		}
		opts += " -Dartex.sinks.tsv=" + ctr
	}
	return opts
}

// appFileMounts converts AppSpec.Files (container path -> host path) into
// docker -v strings. Docker binds host:container, so the value comes first.
func appFileMounts(files map[string]string) []string {
	mounts := make([]string, 0, len(files))
	for ctr, host := range files {
		mounts = append(mounts, host+":"+ctr+":ro")
	}
	return mounts
}

// runVerification executes one plan end to end and returns raw evidence. It
// never returns an error for a *completed* run 鈥?infra failures surface as
// Status=blocked so ARTEX can explain them without touching the finding.
func runVerification(ctx context.Context, d dockerRunner, cfg Config, p *verifier.Plan) *verifier.RunResult {
	res := &verifier.RunResult{
		RunID:       p.RunID,
		Status:      "completed",
		CommandHash: planCommandHash(p),
		StartedAt:   time.Now(),
		ImageDigest: p.Image.Digest,
	}
	shortID := shortRunID(p.RunID)
	outDir := filepath.Join(cfg.OutDir, "run-"+shortID)
	netName := "verifier-" + shortID
	ctrName := "verifier-" + shortID
	tracePath := filepath.Join(outDir, "traces.jsonl")

	// Sidecar service container ids are collected here so the deferred cleanup
	// (declared below) can remove them even when the run is blocked early.
	var serviceIDs []string

	cleanup := func() {
		for _, id := range serviceIDs {
			_ = containerRemoveForce(context.Background(), d, id)
		}
		_ = containerRemoveForce(context.Background(), d, ctrName)
		_ = networkRemove(context.Background(), d, netName)
	}
	defer cleanup()

	// Evidence sink (egress observability). Deny-all listener on the host.
	var sink *egressSink
	if p.Egress.Mode == "none" {
		sink = newEgressSink(p.Egress.SinkPort)
		if err := sink.start(); err != nil {
			return blocked(ctx, d, res, fmt.Sprintf("egress sink: %v", err))
		}
		defer sink.close()
	}

	if err := os.MkdirAll(outDir, 0o777); err != nil {
		return blocked(ctx, d, res, fmt.Sprintf("out dir: %v", err))
	}
	_ = os.Chmod(outDir, 0o777) // nonroot container user must write traces

	// Token-named marker file: path-traversal payloads cannot carry the token
	// in an existing path, so the daemon pre-plants <outDir>/vt-<token>.conf
	// (reachable inside the container as /verifier-out/vt-<token>.conf) and
	// the CWE-22 template reads it — the sink param and the response both
	// carry the token, giving full payload->sink correlation.
	if p.Token != "" {
		_ = os.WriteFile(filepath.Join(outDir, "vt-"+p.Token+".conf"),
			[]byte("verifier-marker "+p.Token+"\n"), 0o644)
	}

	// Docker deletes the DOCKER-ISOLATION chains when the last custom bridge
	// network is removed; the following network create would then fail with a
	// missing STAGE-2 chain. Recreate them defensively before every run.
	if err := ensureIsolationChains(ctx); err != nil {
		return blocked(ctx, d, res, fmt.Sprintf("isolation chains: %v", err))
	}
	netID, err := networkCreate(ctx, d, netName)
	if err != nil {
		return blocked(ctx, d, res, fmt.Sprintf("network create: %v", err))
	}

	gateway, err := bridgeGatewayIP(ctx, d, netID)
	if err != nil {
		return blocked(ctx, d, res, fmt.Sprintf("network gateway: %v", err))
	}
	iso := &isolation{bridgeIface: hostBridgeIface(netID), gatewayIP: gateway, sinkPort: p.Egress.SinkPort}
	if err := iso.setup(ctx); err != nil {
		return blocked(ctx, d, res, fmt.Sprintf("isolation: %v", err))
	}
	defer iso.teardown(context.Background())

	// M1: sidecar services (MySQL etc.) join the same bridge and are reached
	// by container name via docker DNS; bridge-local forwarding is ACCEPTed
	// by the isolation rules, external egress stays denied. Services start
	// BEFORE the app so its first connection (e.g. Hikari pool) succeeds.
	for i := range p.Services {
		svc := &p.Services[i]
		ready := svc.Ready.TimeoutNS
		if ready <= 0 {
			ready = defaultReadyTimeout
		}
		sspec := &containerSpec{
			Name:       svc.Name,
			Network:    netName,
			Image:      svc.Image.Name,
			Command:    svc.Command,
			Env:        svc.Env,
			MountsRO:   appFileMounts(svc.Files),
			MemoryMB:   int64(p.Budget.MemoryMB),
			CPUs:       p.Budget.CPUs,
			CapDropAll: false, // services keep their entrypoint + caps (mysql init chowns)
		}
		sid, err := containerCreateStart(ctx, d, sspec)
		if err != nil {
			return blocked(ctx, d, res, fmt.Sprintf("service %s: %v", svc.Name, err))
		}
		serviceIDs = append(serviceIDs, sid)
		if svc.Ready.Port > 0 {
			sip, err := containerIP(ctx, d, sid)
			if err != nil {
				return blocked(ctx, d, res, fmt.Sprintf("service %s ip: %v", svc.Name, err))
			}
			readyCtx, cancel := context.WithTimeout(ctx, ready)
			defer cancel()
			if err := waitTCP(readyCtx, sip, svc.Ready.Port); err != nil {
				return blocked(ctx, d, res, fmt.Sprintf("service %s ready: %v", svc.Name, err))
			}
		}
	}

	// Probe + app mounts. AppSpec.Files maps container path -> host path;
	// docker binds host:container, so the string is value:key:ro.
	mountsRO := probeMounts(p.Probe)
	mountsRO = append(mountsRO, appFileMounts(p.App.Files)...)
	env := map[string]string{
		"JAVA_TOOL_OPTIONS":   probeJavaOpts(p.Probe),
		"VERIFIER_TRACE_FILE": "/verifier-out/traces.jsonl",
	}
	for k, v := range p.App.Env {
		env[k] = v
	}
	entryPoint, command := "", p.App.Command
	if len(command) > 0 {
		entryPoint, command = command[0], command[1:]
	}
	spec := &containerSpec{
		Name:       ctrName,
		Network:    netName,
		Image:      p.Image.Name,
		EntryPoint: entryPoint,
		Command:    command,
		Env:        env,
		MountsRO:   mountsRO,
		MountsRW:   []string{outDir + ":/verifier-out:rw"},
		MemoryMB:   int64(p.Budget.MemoryMB),
		CPUs:       p.Budget.CPUs,
		User:       "65534:65534", // nobody
		ReadOnly:   true,
		CapDropAll: true,
	}
	cid, err := containerCreateStart(ctx, d, spec)
	if err != nil {
		return blocked(ctx, d, res, fmt.Sprintf("container start: %v", err))
	}
	res.ContainerID = cid
	ctrName = cid

	ip, err := containerIP(ctx, d, cid)
	if err != nil {
		return blocked(ctx, d, res, fmt.Sprintf("container ip: %v", err))
	}
	base := fmt.Sprintf("http://%s:%d", ip, p.App.Port)

	readyCtx, cancel := context.WithTimeout(ctx, p.App.ReadyTimeout)
	defer cancel()
	if err := waitHealth(readyCtx, base, p.App.HealthPath); err != nil {
		return blocked(ctx, d, res, fmt.Sprintf("health: %v", err))
	}

	// M8: settle. Boot-time instrumentation noise (fat war/spring boot deploy
	// can emit 40-60k traces) must finish BEFORE replaying, otherwise the
	// replay-time sink traces either hit the agent trace cap or are cut off
	// when the daemon reads the file. Wait until the trace file stops
	// growing; a missing file (probe disabled) settles immediately.
	if err := waitTraceSettle(readyCtx, tracePath, 2*time.Second); err != nil {
		return blocked(ctx, d, res, fmt.Sprintf("trace settle: %v", err))
	}

	// Replay: baseline then variants. The baseline carries the first (benign)
	// template value WITHOUT a payload id so the app's normal behaviour is
	// observed — a bare entry request would 500 for query-parameter apps
	// (missing required param) and poison the response diff.
	client := noProxyClient(15 * time.Second)
	var baseline *verifier.Payload
	if len(p.Payloads) > 0 {
		baseline = &verifier.Payload{Value: p.Payloads[0].Value}
	}
	respBase, err := replayRequest(client, base, p.Entry, baseline, p.Token)
	if err == nil {
		res.Responses = append(res.Responses, *respBase)
	} else {
		res.Responses = append(res.Responses, verifier.ResponseRecord{Request: describeRequest(p.Entry, baseline), Err: err.Error()})
	}
	for i := 1; i < len(p.Payloads); i++ {
		pl := &p.Payloads[i]
		for r := 0; r < pl.RepeatCount; r++ {
			rec, err := replayRequest(client, base, p.Entry, pl, p.Token)
			if err == nil {
				res.Responses = append(res.Responses, *rec)
			} else {
				res.Responses = append(res.Responses, verifier.ResponseRecord{PayloadID: pl.ID, Request: describeRequest(p.Entry, pl), Err: err.Error()})
			}
			if len(res.Responses) >= p.Budget.MaxReplays {
				break
			}
		}
	}

	// Collect evidence (after the app has flushed traces).
	time.Sleep(500 * time.Millisecond)
	if tr, err := readTraceFile(tracePath, p.Budget.MaxTraceKB); err == nil {
		res.Traces = tr
	} else {
		res.LogTail += fmt.Sprintf("\n[trace] %v", err)
	}
	markHasToken(res.Traces, p.Token)
	if logs, err := containerLogTail(ctx, d, cid, 8192); err == nil {
		res.LogTail = logs
	}
	if sink != nil {
		res.Egress = sink.records()
	}
	res.EndedAt = time.Now()
	return res
}

func blocked(ctx context.Context, d dockerRunner, res *verifier.RunResult, why string) *verifier.RunResult {
	res.Status = "blocked"
	res.Error = why
	// Attach whatever the container printed 鈥?blocked runs otherwise carry no
	// diagnosis for why the app never came up (agent boot failure, JVM crash鈥?.
	if res.ContainerID != "" {
		if logs, err := containerLogTail(ctx, d, res.ContainerID, 8192); err == nil && logs != "" {
			res.LogTail = logs
		}
	}
	res.EndedAt = time.Now()
	return res
}

// noProxyClient returns an HTTP client that ignores ambient proxy settings
// (the daemon's replay must go straight to the container).
func noProxyClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{Proxy: nil},
	}
}

// waitTCP polls a TCP port until it accepts a connection or the context
// expires — sidecar readiness (e.g. MySQL) before the app starts.
func waitTCP(ctx context.Context, host string, port int) error {
	for {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 3*time.Second)
		if err == nil {
			conn.Close()
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("port %s:%d not ready: %w", host, port, ctx.Err())
		case <-time.After(2 * time.Second):
		}
	}
}

// waitHealth polls the app until it answers over HTTP or the context
// expires. ANY HTTP response (2xx-5xx) counts as ready: reachability is the
// signal, not the app's own health verdict — Spring Boot actuator /health
// returns 503 while a dependency (e.g. MySQL) is DOWN, which is exactly the
// state we want to probe. Connection failures keep polling.
func waitHealth(ctx context.Context, base, path string) error {
	if path == "" {
		path = "/"
	}
	client := noProxyClient(3 * time.Second)
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err == nil {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if resp.StatusCode >= 100 && resp.StatusCode < 600 {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("app not ready at %s%s: %w", base, path, ctx.Err())
		case <-time.After(2 * time.Second):
		}
	}
}

// waitTraceSettle polls the trace file size until two consecutive polls see
// no growth, meaning boot-time noise has settled and replay-time traces will
// be captured. A missing or unreadable file counts as size 0 (probe
// disabled) and settles on the first equal pair. Bounded by ctx.
func waitTraceSettle(ctx context.Context, tracePath string, poll time.Duration) error {
	if poll <= 0 {
		poll = 2 * time.Second
	}
	var prev int64 = -1
	for {
		var cur int64
		if st, err := os.Stat(tracePath); err == nil {
			cur = st.Size()
		}
		if prev >= 0 && cur == prev {
			return nil
		}
		prev = cur
		select {
		case <-ctx.Done():
			return fmt.Errorf("trace file did not settle: %w", ctx.Err())
		case <-time.After(poll):
		}
	}
}

// replayRequest sends one request and captures the response record.
func replayRequest(client *http.Client, base string, e verifier.EntrySpec, pl *verifier.Payload, token string) (*verifier.ResponseRecord, error) {
	start := time.Now()
	req, err := buildReplayRequest(base, e, pl, token)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return &verifier.ResponseRecord{
			PayloadID: payloadID(pl), Request: describeRequest(e, pl),
			LatencyMS: time.Since(start).Milliseconds(), Err: err.Error(),
		}, nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	sum := sha256.Sum256(body)
	rec := &verifier.ResponseRecord{
		PayloadID:  payloadID(pl),
		Request:    describeRequest(e, pl),
		Status:     resp.StatusCode,
		BodyHash:   "sha256:" + hex.EncodeToString(sum[:]),
		BodyLen:    len(body),
		BodyPrefix: string(body[:min(len(body), 512)]),
		TokenEcho:  token != "" && bytes.Contains(body, []byte(token)), // M7-4 evidence
		LatencyMS:  time.Since(start).Milliseconds(),
	}
	return rec, nil
}

func payloadID(pl *verifier.Payload) string {
	if pl == nil {
		return ""
	}
	return pl.ID
}

// buildReplayRequest assembles the request; pl == nil means baseline (no
// injection).
func buildReplayRequest(base string, e verifier.EntrySpec, pl *verifier.Payload, token string) (*http.Request, error) {
	method := strings.ToUpper(e.Method)
	if method == "" {
		method = http.MethodGet
	}
	target := base + e.Path
	var body io.Reader
	if pl != nil {
		switch {
		case e.TaintPosition == "query" || e.TaintPosition == "":
			qp := e.QueryParam
			if qp == "" {
				qp = "q"
			}
			// M7-2: multi-value channels repeat the payload under the same
			// name so every index a getParameterValues consumer may read
			// (values[0], values[1], joined values...) carries the taint.
			target = appendQuery(target, qp, pl.Value)
			if e.TaintMulti {
				target = appendQuery(target, qp, pl.Value)
			}
		case e.TaintPosition == "body":
			body = strings.NewReader(strings.ReplaceAll(e.BodyTemplate, "$PAYLOAD", payloadEncoded(pl)))
		case strings.HasPrefix(e.TaintPosition, "header:"):
			// header injection handled below
		}
	} else if e.BodyTemplate != "" {
		body = strings.NewReader(e.BodyTemplate)
	}
	req, err := http.NewRequest(method, target, body)
	if err != nil {
		return nil, err
	}
	payloadValue := ""
	if pl != nil {
		payloadValue = payloadEncoded(pl)
	}
	for k, v := range e.Headers {
		// Header templates may carry the injection point itself (Authorization:
		// Bearer $PAYLOAD, X-Forwarded-For: $PAYLOAD, custom auth headers...).
		if strings.Contains(v, "$PAYLOAD") {
			v = strings.ReplaceAll(v, "$PAYLOAD", payloadValue)
		}
		req.Header.Set(k, v)
	}
	if pl != nil {
		switch {
		case strings.HasPrefix(e.TaintPosition, "header:"):
			h := strings.TrimPrefix(e.TaintPosition, "header:")
			req.Header.Set(h, payloadValue)
			if e.TaintMulti {
				req.Header.Add(h, payloadValue)
			}
		case strings.HasPrefix(e.TaintPosition, "cookie:"):
			if name := strings.TrimPrefix(e.TaintPosition, "cookie:"); name != "" {
				pair := name + "=" + payloadValue
				if e.TaintMulti {
					pair = pair + "; " + pair
				}
				if prev := req.Header.Get("Cookie"); prev != "" {
					req.Header.Set("Cookie", prev+"; "+pair)
				} else {
					req.Header.Set("Cookie", pair)
				}
			}
		}
		if e.TaintHeader != "" {
			req.Header.Set(e.TaintHeader, token)
		}
	}
	return req, nil
}

// payloadEncoded returns the payload value, percent-encoded when the variant
// requests it (Encode == "url", M6-4). The query position is excluded: it is
// always escaped by appendQuery and double-escaping would corrupt it.
func payloadEncoded(pl *verifier.Payload) string {
	if pl == nil {
		return ""
	}
	if pl.Encode == "url" {
		return url.QueryEscape(pl.Value)
	}
	return pl.Value
}

func appendQuery(target, key, value string) string {
	sep := "?"
	if strings.Contains(target, "?") {
		sep = "&"
	}
	return target + sep + url.QueryEscape(key) + "=" + url.QueryEscape(value)
}

func describeRequest(e verifier.EntrySpec, pl *verifier.Payload) string {
	method := strings.ToUpper(e.Method)
	if method == "" {
		method = "GET"
	}
	s := method + " " + e.Path
	if pl != nil {
		switch {
		case e.TaintPosition == "query" || e.TaintPosition == "":
			s += "?" + url.QueryEscape(e.QueryParam) + "=<payload>"
		case e.TaintPosition == "body":
			s += " body=<payload>"
		case strings.HasPrefix(e.TaintPosition, "header:"):
			s += " " + strings.TrimPrefix(e.TaintPosition, "header:") + ": <payload>"
		}
	}
	return s
}

// readTraceFile parses the agent's JSONL trace output, bounded.
//
// The cap must not truncate the evidence: the probe records startup noise
// first and the replay-time sink traces LAST, so when the file exceeds the
// limit the reader keeps the TAIL (the evidence window), skipping the
// leading partial line rather than the trailing lines.
func readTraceFile(path string, maxKB int64) ([]verifier.ProbeTrace, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	limit := int64(1 << 20)
	if maxKB > 0 {
		limit = maxKB * 1024
	}
	start := int64(0)
	if st, err := f.Stat(); err == nil && st.Size() > limit {
		// keep the tail; skip forward to the first newline at/after the cut
		start = st.Size() - limit
		if _, err := f.Seek(start, io.SeekStart); err == nil {
			br := bufio.NewReader(f)
			if line, err := br.ReadString('\n'); err == nil {
				start += int64(len(line))
				if _, err := f.Seek(start, io.SeekStart); err != nil {
					return nil, err
				}
			} else if err == io.EOF {
				start = 0
				if _, err := f.Seek(0, io.SeekStart); err != nil {
					return nil, err
				}
			}
		}
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return nil, err
	}
	var traces []verifier.ProbeTrace
	dec := json.NewDecoder(f)
	for {
		var t verifier.ProbeTrace
		if err := dec.Decode(&t); err != nil {
			if err == io.EOF {
				break
			}
			return traces, nil // tolerate partial lines
		}
		traces = append(traces, t)
	}
	return traces, nil
}

// markHasToken flags traces whose sink params contain the run token.
func markHasToken(traces []verifier.ProbeTrace, token string) {
	if token == "" {
		return
	}
	for i := range traces {
		for _, p := range traces[i].Params {
			if strings.Contains(p, token) {
				traces[i].HasToken = true
				break
			}
		}
	}
}

func shortRunID(runID string) string {
	sum := sha256.Sum256([]byte(runID))
	return hex.EncodeToString(sum[:6])
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
