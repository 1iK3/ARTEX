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
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/audit"
	"github.com/Autumn-27/artex/db"
)

type auditDynamicVerifyRequest struct {
	Confirm bool `json:"confirm"`
}

type auditDynamicVerifyBatchRequest struct {
	FindingIDs []int64 `json:"finding_ids"`
	Confirm    bool    `json:"confirm"`
}

// auditDynamicVerifyStart builds (preview) or enqueues (confirm) one finding's
// dynamic verification.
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
	finding, err := s.m.pg.GetFinding(findingID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if finding == nil {
		writeErr(w, http.StatusNotFound, "finding 不存在")
		return
	}
	plan, _, err := buildVerificationPlan(taskID, finding, t.AuditConfig)
	if err != nil {
		writeDynamicVerifyError(w, err)
		return
	}
	var req auditDynamicVerifyRequest
	_ = json.NewDecoder(r.Body).Decode(&req) // empty body = preview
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
	writeJSON(w, http.StatusAccepted, map[string]any{
		"validation_id": v.ID,
		"status":        v.Status,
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

	results := make([]map[string]any, 0, len(req.FindingIDs))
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
		plan, _, err := buildVerificationPlan(taskID, finding, t.AuditConfig)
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
	plan, _, err := buildVerificationPlan(taskID, finding, t.AuditConfig)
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
