package server

// IAST dynamic-verification HTTP surface (立项 §8):
//
//	POST /api/tasks/{id}/audit/findings/{fid}/dynamic-verify       两段式：preview / confirm
//	POST /api/tasks/{id}/audit/findings/dynamic-verify-batch       批量（上限 dynamic_verify.max_findings）
//	GET  /api/tasks/{id}/audit/findings/dynamic-verify             最新一条（?finding_id= 过滤）
//	GET  /api/tasks/{id}/audit/findings/dynamic-verify/{vid}       单条详情
//	POST /api/tasks/{id}/audit/findings/dynamic-verify/{vid}/rerun 重跑（新建一条记录）
//
// Preview is side-effect free (builds the plan only); confirm persists a
// finding_dynamic_validations row and enqueues the serialized run.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/audit"
	"github.com/Autumn-27/artex/db"
)

type auditDynamicVerifyRequest struct {
	Confirm bool `json:"confirm"`
	// Wait, when true, blocks the response until the run reaches a terminal
	// status (verdict/failed) or the configured budget expires (M6-3).
	Wait bool `json:"wait"`
	// Entry overrides the replay entry for this finding (M6-1). Resolution
	// order: override > task-level entry > source-derived > builtin template.
	Entry *audit.DynamicVerifyEntryConfig `json:"entry,omitempty"`
}

type auditDynamicVerifyBatchItem struct {
	ID    int64                           `json:"id"`
	Entry *audit.DynamicVerifyEntryConfig `json:"entry,omitempty"`
}

type auditDynamicVerifyBatchRequest struct {
	FindingIDs []int64                       `json:"finding_ids"`
	Findings   []auditDynamicVerifyBatchItem `json:"findings,omitempty"`
	Confirm    bool                          `json:"confirm"`
	Wait       bool                          `json:"wait"`
	// Parallel runs the wait loop concurrently (M7-1). The verifier daemon
	// bounds real concurrency (max_parallel); preview/enqueue stays serial so
	// planning errors keep their per-finding ordering.
	Parallel bool `json:"parallel"`
}

// auditDynamicVerifyStart builds (preview) or enqueues (confirm) one finding's
// dynamic verification. The request may carry an entry override (M6-1) and a
// wait flag that turns confirm into a synchronous verdict (M6-3).
func (s *Server) auditDynamicVerifyStart(w http.ResponseWriter, r *http.Request) {
	t, ok := s.auditTaskForRequest(w, r)
	if !ok {
		return
	}
	taskID, err := parseTaskID(t.ID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	findingID, err := auditPathInt64(r, "fid")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "finding id 无效: "+err.Error())
		return
	}
	var req auditDynamicVerifyRequest
	_ = json.NewDecoder(r.Body).Decode(&req) // empty body = preview
	if req.Entry != nil {
		if err := validateRequestEntry(req.Entry); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	finding, err := s.m.pg.GetFinding(findingID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if finding == nil {
		writeErr(w, http.StatusNotFound, "finding 不存在")
		return
	}
	plan, dv, err := buildVerificationPlan(taskID, finding, t.AuditConfig, req.Entry)
	if err != nil {
		writeDynamicVerifyError(w, err)
		return
	}
	if !req.Confirm {
		writeJSON(w, http.StatusOK, map[string]any{
			"plan":         plan,
			"image":        plan.Image.Name,
			"budget_ms":    plan.Budget.TimeoutNS.Milliseconds(),
			"verdict_hint": dynamicVerdictHint,
			"preview":      true,
		})
		return
	}
	v, err := s.enqueueVerification(r.Context(), t, findingID, plan)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !req.Wait {
		writeJSON(w, http.StatusAccepted, map[string]any{
			"validation_id": v.ID,
			"status":        v.Status,
			"run_id":        plan.RunID,
		})
		return
	}
	// Synchronous mode: poll to a terminal status. The budget bounds the wait;
	// the +120s covers container/image warm-up the budget does not account for.
	pollCtx, cancel := context.WithTimeout(r.Context(), time.Duration(dv.Budget.TimeoutS)*time.Second+120*time.Second)
	defer cancel()
	v, err = waitDynamicValidation(pollCtx, s.m.pg, v.ID)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			writeErr(w, http.StatusGatewayTimeout, "等待验证结果超时（dynamic_verify.budget.timeout_s）")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"validation_id": v.ID,
		"status":        v.Status,
		"verdict":       v.Verdict,
		"run_id":        plan.RunID,
	})
}

// auditDynamicVerifyBatch runs the two-phase flow for a list of findings; the
// per-finding outcome is reported in "results" so one bad finding does not
// abort the batch.
func (s *Server) auditDynamicVerifyBatch(w http.ResponseWriter, r *http.Request) {
	t, ok := s.auditTaskForRequest(w, r)
	if !ok {
		return
	}
	taskID, err := parseTaskID(t.ID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req auditDynamicVerifyBatchRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	if len(req.FindingIDs) == 0 {
		writeErr(w, http.StatusBadRequest, "finding_ids 不能为空")
		return
	}
	dv, err := dynamicVerifyConfigForTask(t)
	if err != nil {
		writeDynamicVerifyError(w, err)
		return
	}
	if len(req.FindingIDs) > dv.MaxFindings {
		writeErr(w, http.StatusBadRequest,
			fmt.Sprintf("单批最多 %d 个 finding（dynamic_verify.max_findings）", dv.MaxFindings))
		return
	}

	// M6-1: per-finding entry overrides keyed by finding id.
	overrides := make(map[int64]*audit.DynamicVerifyEntryConfig, len(req.Findings))
	for _, item := range req.Findings {
		if item.Entry == nil {
			continue
		}
		if err := validateRequestEntry(item.Entry); err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("findings[%d].entry: %v", item.ID, err))
			return
		}
		overrides[item.ID] = item.Entry
	}

	results := make([]map[string]any, 0, len(req.FindingIDs))
	parallel := req.Parallel && req.Confirm && req.Wait
	type waiter struct {
		entry map[string]any
		v     *db.DynamicValidation
	}
	waiters := make([]waiter, 0, len(req.FindingIDs))
	for _, findingID := range req.FindingIDs {
		entry := map[string]any{"finding_id": findingID}
		results = append(results, entry)
		finding, err := s.m.pg.GetFinding(findingID)
		if err != nil {
			entry["error"] = err.Error()
			continue
		}
		if finding == nil {
			entry["error"] = "finding 不存在"
			continue
		}
		plan, _, err := buildVerificationPlan(taskID, finding, t.AuditConfig, overrides[findingID])
		if err != nil {
			entry["error"] = err.Error()
			continue
		}
		if !req.Confirm {
			entry["plan"] = plan
			continue
		}
		v, err := s.enqueueVerification(r.Context(), t, findingID, plan)
		if err != nil {
			entry["error"] = err.Error()
			continue
		}
		entry["validation_id"] = v.ID
		entry["status"] = v.Status
		if !req.Wait {
			continue
		}
		if parallel {
			waiters = append(waiters, waiter{entry: entry, v: v})
			continue
		}
		pollCtx, cancel := context.WithTimeout(r.Context(), time.Duration(dv.Budget.TimeoutS)*time.Second+120*time.Second)
		v, err = waitDynamicValidation(pollCtx, s.m.pg, v.ID)
		cancel()
		if err != nil {
			entry["error"] = "等待结果超时: " + err.Error()
			continue
		}
		entry["status"] = v.Status
		entry["verdict"] = v.Verdict
	}
	if len(waiters) > 0 {
		var wg sync.WaitGroup
		for _, w := range waiters {
			wg.Add(1)
			go func(w waiter) {
				defer wg.Done()
				pollCtx, cancel := context.WithTimeout(r.Context(), time.Duration(dv.Budget.TimeoutS)*time.Second+120*time.Second)
				defer cancel()
				v, err := waitDynamicValidation(pollCtx, s.m.pg, w.v.ID)
				if err != nil {
					w.entry["error"] = "等待结果超时: " + err.Error()
					return
				}
				w.entry["status"] = v.Status
				w.entry["verdict"] = v.Verdict
			}(w)
		}
		wg.Wait()
	}
	status := http.StatusOK
	if req.Confirm {
		status = http.StatusAccepted
	}
	writeJSON(w, status, map[string]any{"preview": !req.Confirm, "results": results})
}

// auditDynamicVerifyLatest returns the newest validation for a finding (or for
// the whole task when finding_id is absent / 0).
func (s *Server) auditDynamicVerifyLatest(w http.ResponseWriter, r *http.Request) {
	t, ok := s.auditTaskForRequest(w, r)
	if !ok {
		return
	}
	taskID, err := parseTaskID(t.ID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var findingID int64
	if raw := strings.TrimSpace(r.URL.Query().Get("finding_id")); raw != "" {
		findingID, err = strconv.ParseInt(raw, 10, 64)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "finding_id 无效")
			return
		}
	}
	v, err := s.m.pg.LatestDynamicValidation(r.Context(), taskID, findingID)
	if err != nil {
		if errors.Is(err, db.ErrDynamicValidationNotFound) {
			writeErr(w, http.StatusNotFound, "暂无动态验证记录")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// auditDynamicVerifyDetail returns one validation row, scoped to the task.
func (s *Server) auditDynamicVerifyDetail(w http.ResponseWriter, r *http.Request) {
	t, ok := s.auditTaskForRequest(w, r)
	if !ok {
		return
	}
	taskID, err := parseTaskID(t.ID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	vid, err := auditPathInt64(r, "vid")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "validation id 无效: "+err.Error())
		return
	}
	v, err := s.m.pg.GetDynamicValidation(r.Context(), vid)
	if err != nil {
		if errors.Is(err, db.ErrDynamicValidationNotFound) {
			writeErr(w, http.StatusNotFound, "动态验证记录不存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if v.TaskID != taskID {
		// Don't leak another task's validation history.
		writeErr(w, http.StatusNotFound, "动态验证记录不存在")
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// auditDynamicVerifyRerun re-plans a previous validation's finding and enqueues
// a fresh run (new row; history is append-only).
func (s *Server) auditDynamicVerifyRerun(w http.ResponseWriter, r *http.Request) {
	t, ok := s.auditTaskForRequest(w, r)
	if !ok {
		return
	}
	taskID, err := parseTaskID(t.ID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	vid, err := auditPathInt64(r, "vid")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "validation id 无效: "+err.Error())
		return
	}
	old, err := s.m.pg.GetDynamicValidation(r.Context(), vid)
	if err != nil {
		if errors.Is(err, db.ErrDynamicValidationNotFound) {
			writeErr(w, http.StatusNotFound, "动态验证记录不存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if old.TaskID != taskID {
		writeErr(w, http.StatusNotFound, "动态验证记录不存在")
		return
	}
	finding, err := s.m.pg.GetFinding(old.FindingID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if finding == nil {
		writeErr(w, http.StatusNotFound, "finding 不存在")
		return
	}
	plan, _, err := buildVerificationPlan(taskID, finding, t.AuditConfig, nil)
	if err != nil {
		writeDynamicVerifyError(w, err)
		return
	}
	v, err := s.enqueueVerification(r.Context(), t, old.FindingID, plan)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"validation_id": v.ID,
		"previous_id":   old.ID,
		"status":        v.Status,
	})
}

// validateRequestEntry normalizes and validates a per-request entry override.
// Unlike task-level config (where unknown encoders are dropped during
// normalization), a per-request encoder typo is rejected loudly — the override
// is authored in the request and must round-trip exactly.
func validateRequestEntry(e *audit.DynamicVerifyEntryConfig) error {
	if e == nil {
		return errors.New("entry 覆写不能为空")
	}
	if enc := strings.ToLower(strings.TrimSpace(e.Encode)); enc != "" && enc != "url" {
		return fmt.Errorf("entry 覆写 encode 必须是空或 \"url\"，实际 %q", e.Encode)
	}
	ee := audit.NormalizeDynamicVerifyEntryConfig(e)
	if ee == nil {
		return errors.New("entry 覆写缺少 path")
	}
	return audit.ValidateDynamicVerifyEntryConfig(ee)
}

// waitDynamicValidation polls a validation row until it reaches a terminal
// status (verdict / failed) or the context expires (M6-3 synchronous mode).
func waitDynamicValidation(ctx context.Context, pg *db.DB, id int64) (*db.DynamicValidation, error) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		v, err := pg.GetDynamicValidation(ctx, id)
		if err != nil {
			return nil, err
		}
		switch v.Status {
		case db.DynamicValidationVerdict, db.DynamicValidationFailed:
			return v, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}

const dynamicVerdictHint = "sink 命中(含 token) + （响应差异或 egress 回调）→ confirmed；仅命中 → partially_confirmed；未命中 → not_reproduced；基础设施/预算失败 → blocked"

// dynamicVerifyConfigForTask returns the normalized config, erroring when the
// task does not enable dynamic verification.
func dynamicVerifyConfigForTask(t *Task) (*audit.DynamicVerifyConfig, error) {
	var cfg audit.Config
	if len(t.AuditConfig) > 0 {
		raw := strings.TrimSpace(string(t.AuditConfig))
		if raw != "" && raw != "null" {
			if err := json.Unmarshal(t.AuditConfig, &cfg); err != nil {
				return nil, fmt.Errorf("解析 audit 配置失败: %w", err)
			}
		}
	}
	dv := audit.NormalizeDynamicVerifyConfig(cfg.DynamicVerify)
	if dv == nil || !dv.Enabled {
		return nil, errDynamicVerifyNotEnabled
	}
	return dv, nil
}

// auditPathInt64 parses a positive int64 from a Go 1.22 path value.
func auditPathInt64(r *http.Request, name string) (int64, error) {
	raw := strings.TrimSpace(r.PathValue(name))
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("应为正整数，实际 %q", raw)
	}
	return v, nil
}

// writeDynamicVerifyError maps orchestration errors onto HTTP statuses.
func writeDynamicVerifyError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errDynamicVerifyNotEnabled), errors.Is(err, errDynamicVerifyUnsupported):
		writeErr(w, http.StatusConflict, err.Error())
	default:
		writeErr(w, http.StatusBadRequest, err.Error())
	}
}
