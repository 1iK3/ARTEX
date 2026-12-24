package server

// IAST dynamic-verification orchestration (立项 §6-§8, M0):
//
//   - POST /api/tasks/{id}/audit/findings/{fid}/dynamic-verify
//     builds a verifier.Plan from the finding and the task's frozen
//     audit_config.dynamic_verify; without {"confirm":true} it returns a
//     preview, with confirm it persists a finding_dynamic_validations row and
//     enqueues the run.
//   - The run is executed serially against the cmd/verifier daemon (one at a
//     time in M0) and the raw evidence is stored on the validation row. The
//     verdict (confirmed / partially_confirmed / not_reproduced / blocked) is
//     computed by ARTEX and, for confirmed/not_reproduced, applied to the
//     finding via UpdateFindingVerification with method "iast".
//
// The daemon is addressed via ARTEX_VERIFIER_URL (default http://127.0.0.1:9393)
// and authenticated with ARTEX_VERIFIER_TOKEN (Bearer).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/audit"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/verifier"
)

const (
	verifierDefaultURL           = "http://127.0.0.1:9393"
	verifierEgressSinkPort       = 9394
	verifierRunTimeoutMargin     = 30 * time.Second
	verifierMaxTraceKB           = 262144 // 256MB: heavy apps (OWASP Benchmark boot) write ~45MB of traces; the evidence-bearing replay traces sit at the END of the file, so the cap must comfortably exceed the whole boot profile
	verifierMaxReplays           = 16
	verifierAppJarContainer      = "/app/testapp.jar"
	verifierAppHealthPath        = "/health"
	verifierAppReadyTimeout      = 60 * time.Second
	verifierEvidenceMaxReason    = 4000
	verifierReportRefreshTimeout = 30 * time.Second
)

var (
	errDynamicVerifyNotEnabled  = errors.New("该任务未启用 dynamic_verify")
	errDynamicVerifyUnsupported = errors.New("finding 不满足动态验证条件")
)

// dynamicVerifyEntries maps a CWE to the replay request shape used by the M0
// testapp and its payload templates (verifier/templates.go). Routes not
// implemented by the target app yield 404 at replay time, which surfaces as
// "not_reproduced" — an honest result rather than a fake pass. Real
// applications override these per task via dynamic_verify.entries.
var dynamicVerifyEntries = map[string]audit.DynamicVerifyEntryConfig{
	"CWE-78":   {Method: "GET", Path: "/exec", TaintPosition: "query", QueryParam: "cmd"},
	"CWE-22":   {Method: "GET", Path: "/read", TaintPosition: "query", QueryParam: "file"},
	"CWE-918":  {Method: "GET", Path: "/fetch", TaintPosition: "query", QueryParam: "url"},
	"CWE-89":   {Method: "POST", Path: "/sql", TaintPosition: "body", BodyTemplate: `{"q":"$PAYLOAD"}`},
	"CWE-502":  {Method: "POST", Path: "/deser", TaintPosition: "body", BodyTemplate: `$PAYLOAD`, ContentType: "application/json"},
	"CWE-79":   {Method: "GET", Path: "/echo", TaintPosition: "query", QueryParam: "q"},
	"CWE-434":  {Method: "POST", Path: "/file/upload", TaintPosition: "body", BodyTemplate: `$PAYLOAD`, ContentType: "multipart/form-data; boundary=" + verifier.MultipartBoundary},
	"CWE-1321": {Method: "POST", Path: "/settings", TaintPosition: "body", BodyTemplate: `$PAYLOAD`},
}

// dynamicVerifyEntryFor resolves the replay entry for a CWE, merging the
// task-level entries override (non-empty fields win) over the built-in
// template. A CWE with no built-in template and no override is unsupported.
func dynamicVerifyEntryFor(cwe string, dv *audit.DynamicVerifyConfig) (audit.DynamicVerifyEntryConfig, bool) {
	entry, ok := dynamicVerifyEntries[cwe]
	if dv != nil {
		if override, has := dv.Entries[cwe]; has && override != nil && override.Path != "" {
			ok = true
			if override.Method != "" {
				entry.Method = override.Method
			}
			if override.Path != "" {
				entry.Path = override.Path
			}
			if override.TaintPosition != "" {
				entry.TaintPosition = override.TaintPosition
			}
			if override.QueryParam != "" {
				entry.QueryParam = override.QueryParam
			}
			if override.BodyTemplate != "" {
				entry.BodyTemplate = override.BodyTemplate
			}
			if override.ContentType != "" {
				entry.ContentType = override.ContentType
			}
			if len(override.Headers) > 0 {
				merged := make(map[string]string, len(entry.Headers)+len(override.Headers))
				for k, v := range entry.Headers {
					merged[k] = v
				}
				for k, v := range override.Headers {
					merged[k] = v
				}
				entry.Headers = merged
			}
		}
	}
	return entry, ok
}

// contentTypeHeader renders the Content-Type entry field into the daemon's
// generic header map (the daemon replays EntrySpec.Headers verbatim).
func contentTypeHeader(contentType string) map[string]string {
	if contentType == "" {
		return nil
	}
	return map[string]string{"Content-Type": contentType}
}

// entryHeaders merges the entry's static headers over the Content-Type header
// (task-level Headers win). Values may carry "$PAYLOAD" templates, which the
// daemon substitutes per payload variant.
func entryHeaders(entry audit.DynamicVerifyEntryConfig) map[string]string {
	merged := contentTypeHeader(entry.ContentType)
	if len(entry.Headers) == 0 {
		return merged
	}
	out := make(map[string]string, len(merged)+len(entry.Headers))
	for k, v := range merged {
		out[k] = v
	}
	for k, v := range entry.Headers {
		out[k] = v
	}
	return out
}

// validateDynamicVerifyEligibility gates a finding for dynamic verification:
// verification state, payload-template support, and M0 language support.
func validateDynamicVerifyEligibility(finding *db.DBFinding, dv *audit.DynamicVerifyConfig) error {
	switch strings.ToLower(strings.TrimSpace(finding.Verification)) {
	case "", audit.VerificationUnverified, audit.VerificationCandidate, audit.VerificationConfirmed:
	default:
		return fmt.Errorf("%w: 当前 verification=%q（仅 unverified/candidate/confirmed 可动态验证）", errDynamicVerifyUnsupported, finding.Verification)
	}
	if !verifier.SupportedCWE(finding.CWEID) {
		return fmt.Errorf("%w: CWE %s 尚无载荷模板", errDynamicVerifyUnsupported, finding.CWEID)
	}
	if !dynamicVerifyLanguageEligible(finding, dv) {
		return fmt.Errorf("%w: M0 仅支持 Java 应用（路径不是 .java 且配置未声明 java）", errDynamicVerifyUnsupported)
	}
	return nil
}

func dynamicVerifyLanguageEligible(finding *db.DBFinding, dv *audit.DynamicVerifyConfig) bool {
	if strings.HasSuffix(strings.ToLower(finding.CodePath), ".java") {
		return true
	}
	for _, lang := range dv.Languages {
		if lang == "java" {
			return true
		}
	}
	return false
}

// buildVerificationPlan turns a finding into an executable plan. It is pure
// (no daemon interaction), so it is unit-testable. Returns the normalized
// dynamic-verify config alongside the plan.
//
// entryOverride, when non-nil, is a per-request replay entry that takes
// precedence over every configured/default entry (M6-1). Resolution order:
// override > task-level entries (explicitly configured for this CWE) >
// best-effort derivation from the finding's source file (M6-2, only when no
// task-level entry is configured) > builtin per-CWE template.
func buildVerificationPlan(taskID int64, finding *db.DBFinding, auditConfig json.RawMessage, entryOverride *audit.DynamicVerifyEntryConfig) (*verifier.Plan, *audit.DynamicVerifyConfig, error) {
	if finding == nil || finding.TaskID == nil || *finding.TaskID != taskID {
		return nil, nil, errors.New("finding 不属于该任务")
	}
	var cfg audit.Config
	raw := strings.TrimSpace(string(auditConfig))
	if raw != "" && raw != "null" {
		if err := json.Unmarshal(auditConfig, &cfg); err != nil {
			return nil, nil, fmt.Errorf("解析 audit 配置失败: %w", err)
		}
	}
	dv := audit.NormalizeDynamicVerifyConfig(cfg.DynamicVerify)
	if dv == nil || !dv.Enabled {
		return nil, dv, errDynamicVerifyNotEnabled
	}
	if err := validateDynamicVerifyEligibility(finding, dv); err != nil {
		return nil, dv, err
	}
	if dv.App == nil || strings.TrimSpace(dv.App.Jar) == "" {
		return nil, dv, errors.New("dynamic_verify.app.jar 未配置（daemon 宿主上的应用 jar 路径）")
	}
	entry, entryNote, err := resolveDynamicVerifyEntry(finding, dv, &cfg, entryOverride)
	if err != nil {
		return nil, dv, err
	}

	token := verifier.TaintToken()
	port := dv.App.Port
	budget := &verifier.Budget{
		TimeoutNS:  time.Duration(dv.Budget.TimeoutS) * time.Second,
		MemoryMB:   int64(dv.Budget.MemoryMB),
		CPUs:       dv.Budget.CPUs,
		MaxReplays: verifierMaxReplays,
		MaxTraceKB: verifierMaxTraceKB,
	}
	appCommand := []string{"java", "-jar", verifierAppJarContainer, strconv.Itoa(port)}
	if len(dv.App.Command) > 0 {
		appCommand = append([]string(nil), dv.App.Command...)
	}
	appFiles := map[string]string{verifierAppJarContainer: dv.App.Jar}
	for containerPath, hostPath := range dv.App.Files {
		if containerPath == "" || hostPath == "" {
			continue
		}
		appFiles[containerPath] = hostPath
	}
	readyTimeout := time.Duration(dv.App.ReadyTimeoutS) * time.Second
	notes := []string{
		fmt.Sprintf("finding %d: %s %s:%d (verification=%s)", finding.ID, finding.CWEID, finding.CodePath, finding.CodeLine, finding.Verification),
		"IAST M0：镜像需在 daemon 宿主本地（allowlist 按名字匹配），应用为预构建 jar",
	}
	if entryNote != "" {
		notes = append(notes, entryNote)
	}
	plan := &verifier.Plan{
		ProtocolVersion: verifier.ProtocolVersion,
		RunID:           fmt.Sprintf("dynv-%d-%d-%d", taskID, finding.ID, time.Now().UnixNano()),
		FindingID:       finding.ID,
		TaskID:          taskID,
		CWE:             finding.CWEID,
		Image:           verifier.ImageRef{Name: dv.Image},
		Services:        verificationServices(dv),
		App: verifier.AppSpec{
			Command:      appCommand,
			Port:         port,
			HealthPath:   verifierAppHealthPath,
			ReadyTimeout: readyTimeout,
			Files:        appFiles,
		},
		Entry: verifier.EntrySpec{
			Method:        entry.Method,
			Path:          entry.Path,
			BodyTemplate:  entry.BodyTemplate,
			TaintPosition: entry.TaintPosition,
			QueryParam:    entry.QueryParam,
			TaintMulti:    entry.TaintMulti, // M7-2
			Headers:       entryHeaders(*entry),
		},
		Payloads: verifier.PayloadsForFinding(finding.CWEID, token),
		Probe: verifier.ProbeSpec{
			AgentPathOnHost:      dv.App.AgentJar,
			AgentPathInContainer: "/opt/verifier-agent.jar",
			AgentBootPathOnHost:  dv.App.AgentBootJar,
			SinksTsvPathOnHost:   dv.App.SinksTsv,
		},
		Egress: verifier.EgressSpec{Mode: "none", SinkPort: verifierEgressSinkPort},
		Budget: *budget,
		Token:  token,
		Source: verifier.SourceRef{Kind: "path", LocalPath: cfg.LocalPath},
		Notes:  notes,
	}
	if entry.Encode != "" {
		// M6-4: propagate the entry-level encoder to every payload variant.
		for i := range plan.Payloads {
			plan.Payloads[i].Encode = entry.Encode
		}
	}
	return plan, dv, nil
}

// resolveDynamicVerifyEntry picks the replay entry for a finding (M6-1/2):
// per-request override > task-level entry for this CWE > derivation from the
// source file > builtin template. The returned note explains a derived entry
// (it is surfaced in the plan for operator review). Errors surface only when
// neither an explicit/derived entry nor a builtin template exists.
func resolveDynamicVerifyEntry(finding *db.DBFinding, dv *audit.DynamicVerifyConfig, cfg *audit.Config, entryOverride *audit.DynamicVerifyEntryConfig) (*audit.DynamicVerifyEntryConfig, string, error) {
	if entryOverride != nil {
		ee := audit.NormalizeDynamicVerifyEntryConfig(entryOverride)
		if ee == nil {
			return nil, "", errors.New("dynamic_verify 覆写 entry 缺少 path")
		}
		if err := audit.ValidateDynamicVerifyEntryConfig(ee); err != nil {
			return nil, "", err
		}
		note := "entry 覆写生效：" + ee.Method + " " + ee.Path + "（" + ee.TaintPosition + "）"
		return ee, note, nil
	}
	if dv.Entries != nil {
		if e, ok := dv.Entries[finding.CWEID]; ok && e != nil {
			ee := audit.NormalizeDynamicVerifyEntryConfig(e)
			if ee != nil {
				return ee, "", nil // task-level entry, no note
			}
		}
	}
	if entry, note, ok := deriveDynamicVerifyEntry(finding, cfg); ok {
		return entry, note, nil
	}
	if entry, ok := dynamicVerifyEntryFor(finding.CWEID, dv); ok {
		builtin := entry
		return &builtin, "", nil
	}
	return nil, "", fmt.Errorf("%w: CWE %s 无入口模板且无法推导", errDynamicVerifyUnsupported, finding.CWEID)
}

// verificationServices maps the task-level sidecar config to the daemon plan
// contract. Default readiness timeout: 120s (sidecars boot fast; MySQL's own
// init scripts are the slow part and are covered by the run budget).
func verificationServices(dv *audit.DynamicVerifyConfig) []verifier.ServiceSpec {
	if dv == nil || len(dv.Services) == 0 {
		return nil
	}
	services := make([]verifier.ServiceSpec, 0, len(dv.Services))
	for _, s := range dv.Services {
		spec := verifier.ServiceSpec{
			Name:    s.Name,
			Image:   verifier.ImageRef{Name: s.Image},
			Command: append([]string(nil), s.Command...),
			Env:     s.Env,
			Files:   s.Files,
		}
		if s.ReadyPort > 0 {
			timeout := 120 * time.Second
			spec.Ready = verifier.ServiceReady{Port: s.ReadyPort, TimeoutNS: timeout}
		}
		services = append(services, spec)
	}
	return services
}

// ---------------------------------------------------------------- daemon ----

func verifierDaemonEnv() (baseURL, token string) {
	baseURL = strings.TrimRight(strings.TrimSpace(os.Getenv("ARTEX_VERIFIER_URL")), "/")
	if baseURL == "" {
		baseURL = verifierDefaultURL
	}
	token = strings.TrimSpace(os.Getenv("ARTEX_VERIFIER_TOKEN"))
	return baseURL, token
}

// postVerify sends one plan to the daemon and returns the raw evidence.
// A non-2xx response (daemon rejected the plan, e.g. image not allowlisted) is
// surfaced as an error carrying the daemon's reason.
func postVerify(ctx context.Context, plan *verifier.Plan) (*verifier.RunResult, error) {
	baseURL, token := verifierDaemonEnv()
	if token == "" {
		return nil, errors.New("未配置 ARTEX_VERIFIER_TOKEN（daemon 控制令牌）")
	}
	body, err := json.Marshal(plan)
	if err != nil {
		return nil, fmt.Errorf("编码验证计划失败: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/verify", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("daemon 不可达（%s）: %w", baseURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		payload, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, fmt.Errorf("daemon 拒绝计划（HTTP %d）: %s", resp.StatusCode, strings.TrimSpace(string(payload)))
	}
	var out verifier.RunResult
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("解析 daemon 结果失败: %w", err)
	}
	return &out, nil
}

// ---------------------------------------------------------------- verdict ----

// computeDynamicVerdict maps raw daemon evidence to the 立项 §6 verdict table:
//
//	confirmed             = sink 命中 token 且存在外部可观测差异（响应/错误/回连）
//	partially_confirmed   = sink 命中 token 但无外部可观测差异
//	not_reproduced        = 未触达 sink（入口不可达 / 被 sanitizer 拦截）
//	blocked               = 运行失败（daemon 错误、镜像/探针问题）
func computeDynamicVerdict(res *verifier.RunResult) (verdict, reason string, evidence []map[string]any) {
	if res == nil {
		return db.DynamicVerdictBlocked, "daemon 无响应", nil
	}
	if res.Status != "completed" {
		reason := strings.TrimSpace(res.Error)
		if reason == "" {
			reason = "run status=" + res.Status
		}
		if len(reason) > verifierEvidenceMaxReason {
			reason = reason[:verifierEvidenceMaxReason]
		}
		return db.DynamicVerdictBlocked, reason,
			[]map[string]any{{"type": "iast-run-failed", "status": res.Status}}
	}
	sinkHits := 0
	for _, tr := range res.Traces {
		if tr.HasToken {
			sinkHits++
		}
	}
	diff := dynamicResponsesDiffer(res.Responses)
	egress := len(res.Egress) > 0
	evidence = []map[string]any{
		{
			"type":            "iast-summary",
			"token_sink_hits": sinkHits,
			"traces":          len(res.Traces),
			"response_diff":   diff,
			"egress_attempts": len(res.Egress),
			"log_tail_len":    len(res.LogTail),
		},
	}
	switch {
	case sinkHits > 0 && (diff || egress):
		return db.DynamicVerdictConfirmed, "sink 命中 token 且存在外部可观测差异（响应/回连）", evidence
	case sinkHits > 0:
		return db.DynamicVerdictPartiallyConfirmed, "sink 命中 token 但无外部可观测差异", evidence
	default:
		return db.DynamicVerdictNotReproduced, "未复现：入口不可达或 sink 未触达（可能被 sanitizer 拦截）", evidence
	}
}

// dynamicResponsesDiffer compares variant responses against the baseline
// (payload_id == "").
func dynamicResponsesDiffer(responses []verifier.ResponseRecord) bool {
	var baseline *verifier.ResponseRecord
	for i := range responses {
		if responses[i].PayloadID == "" {
			baseline = &responses[i]
			break
		}
	}
	if baseline == nil {
		return false
	}
	for _, r := range responses {
		if r.PayloadID == "" {
			continue
		}
		if r.Status != baseline.Status || r.BodyHash != baseline.BodyHash {
			return true
		}
	}
	return false
}

// dynamicResponsesEchoToken reports whether any replay response carried the
// run token in its body (M7-4 evidence for auto_appeal).
func dynamicResponsesEchoToken(responses []verifier.ResponseRecord, token string) bool {
	if token == "" {
		return false
	}
	for _, r := range responses {
		if r.TokenEcho {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- runner ----

// runVerification executes one persisted validation (the daemon bounds
// concurrency, M7-1), stores raw evidence, computes the verdict, and applies it
// to the finding when the verdict changes it. All DB writes after the run use a
// fresh background context so a request/run timeout never loses the evidence.
func (s *Server) runVerification(v *db.DynamicValidation, plan *verifier.Plan, autoAppeal bool) {
	ctx, cancel := context.WithTimeout(s.ctx, time.Duration(plan.Budget.TimeoutNS)+verifierRunTimeoutMargin)
	defer cancel()

	_ = s.m.pg.MarkDynamicValidationRunning(ctx, v.ID)
	res, err := postVerify(ctx, plan)
	if err != nil {
		_ = s.m.pg.FailDynamicValidation(context.Background(), v.ID, err.Error())
		return
	}

	verdict, reason, evidence := computeDynamicVerdict(res)
	if verdict == db.DynamicVerdictPartiallyConfirmed && autoAppeal &&
		dynamicResponsesEchoToken(res.Responses, plan.Token) {
		// M7-4: the app echoed the taint token — a stronger signal than a
		// mere constant-body diff absence. Promote on request only.
		verdict = db.DynamicVerdictConfirmed
		reason = "sink 命中 token 且响应回显 token（auto_appeal）"
		evidence = append(evidence, map[string]any{"type": "iast-auto-appeal", "token_echo": true})
	}
	tracesJSON, _ := json.Marshal(res.Traces)
	responsesJSON, _ := json.Marshal(res.Responses)
	evidenceJSON, _ := json.Marshal(evidence)
	if err := s.m.pg.CompleteDynamicValidation(
		context.Background(), v.ID, verdict,
		tracesJSON, responsesJSON, evidenceJSON,
		res.ContainerID, res.ImageDigest, res.CommandHash, reason,
	); err != nil {
		// Evidence storage is the audit trail; verdict application below still runs.
		s.logf("dynamic-verify: persist result failed: %v", err)
	}

	// M1: point the finding at the validation rows that exercised it. The
	// backlink is appended for every completed run, regardless of verdict, so a
	// finding's evidence shows its full IAST history (newest first, capped).
	if err := s.m.pg.AppendFindingDynamicValidation(
		context.Background(), plan.TaskID, plan.FindingID, v.ID,
	); err != nil {
		s.logf("dynamic-verify: append validation backlink failed: %v", err)
	}

	reasonForFinding := fmt.Sprintf(
		"IAST 动态验证（run %s，验证记录 %d）：%s；原始证据见 dynamic-validations/%d",
		res.RunID, v.ID, reason, v.ID)
	if len(reasonForFinding) > verifierEvidenceMaxReason {
		reasonForFinding = reasonForFinding[:verifierEvidenceMaxReason]
	}
	switch verdict {
	case db.DynamicVerdictConfirmed:
		confidence := 0.95
		if err := s.m.pg.UpdateFindingVerification(
			context.Background(), plan.TaskID, plan.FindingID,
			audit.VerificationConfirmed, audit.MethodIAST, reasonForFinding, "", &confidence,
		); err != nil {
			s.logf("dynamic-verify: apply confirmed verdict failed: %v", err)
		}
	case db.DynamicVerdictNotReproduced:
		if err := s.m.pg.UpdateFindingVerification(
			context.Background(), plan.TaskID, plan.FindingID,
			audit.VerificationRefuted, audit.MethodIAST, reasonForFinding, reason, nil,
		); err != nil {
			s.logf("dynamic-verify: apply not_reproduced verdict failed: %v", err)
		}
	}

	// The stored report was generated when the task completed; refresh it so
	// the dynamic_verification chapter reflects this run (M0: report stays a
	// deterministic build of the persisted state, refreshed on demand).
	s.refreshAuditReportAfterDynamicVerify(plan.TaskID)
}

// refreshAuditReportAfterDynamicVerify rebuilds the persisted audit report of a
// completed task so post-completion dynamic verification records appear in the
// report's dynamic_verification chapter. It is best-effort: any missing piece
// (session, phases, coverage, gates) leaves the stored report untouched.
func (s *Server) refreshAuditReportAfterDynamicVerify(taskID int64) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	ctx, cancel := context.WithTimeout(s.ctx, verifierReportRefreshTimeout)
	defer cancel()

	t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok || t == nil {
		s.logf("dynamic-verify: refresh report: task %d not found", taskID)
		return
	}
	session, err := s.auditSessionForTask(t)
	if err != nil || session == nil {
		return
	}
	// A terminal session that never persisted a report (e.g. the audit failed
	// mid-round) still gets one built here: partial findings plus the
	// dynamic_verification chapter are more useful than no report at all.
	phases, err := s.m.pg.ListAuditPhases(session.ID, session.Round)
	if err != nil {
		s.logf("dynamic-verify: refresh report: phases: %v", err)
		return
	}
	rows, err := s.m.pg.ListAuditCoverage(session.ID, session.Round)
	if err != nil {
		s.logf("dynamic-verify: refresh report: coverage: %v", err)
		return
	}
	gates, err := auditGatesFromSession(session)
	if err != nil {
		s.logf("dynamic-verify: refresh report: gates: %v", err)
		return
	}
	redact := make([]string, 0, 2)
	redact = addAuditRedactPath(redact, session.SnapshotPath)
	redact = addAuditRedactPath(redact, s.m.dir)
	safeGates := sanitizeAuditGates(gates, redact)

	md, js, err := s.buildAuditReport(ctx, t, session, phases, rows, safeGates, session.Status, time.Now().UTC())
	if err != nil {
		s.logf("dynamic-verify: refresh report: build: %v", err)
		return
	}
	if _, err := s.m.pg.UpdateAuditSession(session.TaskID, db.AuditSessionUpdate{
		ReportJSON: js, SetReportJSON: true,
		ReportMD: &md,
	}); err != nil {
		s.logf("dynamic-verify: refresh report: persist: %v", err)
	}
}

// auditGatesFromSession decodes the persisted gate snapshot (written by
// persistAuditCompletion) back to the map buildAuditReport expects.
func auditGatesFromSession(session *db.AuditSession) (map[string]audit.GateResult, error) {
	if len(session.GateResults) == 0 || strings.TrimSpace(string(session.GateResults)) == "null" {
		return nil, nil
	}
	var object struct {
		Gates map[string]audit.GateResult `json:"gates"`
	}
	if err := json.Unmarshal(session.GateResults, &object); err != nil {
		return nil, err
	}
	return object.Gates, nil
}

// enqueueVerification persists the validation row and starts the run. The
// daemon bounds concurrency (M7-1); the server no longer serializes runs.
func (s *Server) enqueueVerification(ctx context.Context, t *Task, findingID int64, plan *verifier.Plan) (*db.DynamicValidation, error) {
	taskID, err := parseTaskID(t.ID)
	if err != nil {
		return nil, err
	}
	planJSON, _ := json.Marshal(plan)
	v, err := s.m.pg.CreateDynamicValidation(ctx, taskID, findingID, planJSON, plan.Budget.TimeoutNS.Milliseconds())
	if err != nil {
		return nil, err
	}
	autoAppeal := false
	if dv, err := dynamicVerifyConfigForTask(t); err == nil {
		autoAppeal = dv.AutoAppeal // M7-4
	}
	go func() {
		s.runVerification(v, plan, autoAppeal)
	}()
	return v, nil
}

func (s *Server) logf(format string, args ...any) {
	// Package-level log (routed to the log sink) — the server keeps no logger
	// field; every subsystem logs via the standard logger with a [tag].
	log.Printf("[verifier] "+format, args...)
}
