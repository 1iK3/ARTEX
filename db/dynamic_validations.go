package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ErrDynamicValidationNotFound is returned when a validation row does not exist.
var ErrDynamicValidationNotFound = errors.New("动态验证记录不存在")

// DynamicValidation lifecycle statuses.
const (
	DynamicValidationPending = "pending"
	DynamicValidationRunning = "running"
	DynamicValidationVerdict = "verdict"
	DynamicValidationFailed  = "failed"
)

// IAST verdicts (立项 §6).
const (
	DynamicVerdictConfirmed          = "confirmed"
	DynamicVerdictPartiallyConfirmed = "partially_confirmed"
	DynamicVerdictNotReproduced      = "not_reproduced"
	DynamicVerdictBlocked            = "blocked"
)

// DynamicValidation is a row in finding_dynamic_validations: one IAST run for
// one finding. plan/probe_traces/responses/evidence_refs are JSONB payloads.
type DynamicValidation struct {
	ID           int64           `json:"id"`
	TaskID       int64           `json:"task_id"`
	FindingID    int64           `json:"finding_id"`
	Status       string          `json:"status"`
	Verdict      string          `json:"verdict"`
	ContainerID  string          `json:"container_id"`
	ImageDigest  string          `json:"image_digest"`
	CommandHash  string          `json:"command_hash"`
	Plan         json.RawMessage `json:"plan"`
	ProbeTraces  json.RawMessage `json:"probe_traces"`
	Responses    json.RawMessage `json:"responses"`
	EvidenceRefs json.RawMessage `json:"evidence_refs"`
	Error        string          `json:"error"`
	BudgetMS     int64           `json:"budget_ms"`
	CreatedAt    time.Time       `json:"created_at"`
	UpdatedAt    time.Time       `json:"updated_at"`
}

// CreateDynamicValidation inserts a pending validation row and returns it.
func (d *DB) CreateDynamicValidation(ctx context.Context, taskID, findingID int64, plan []byte, budgetMS int64) (*DynamicValidation, error) {
	if len(plan) == 0 {
		plan = []byte("{}")
	}
	v := &DynamicValidation{
		TaskID:    taskID,
		FindingID: findingID,
		Status:    DynamicValidationPending,
		Plan:      json.RawMessage(plan),
		BudgetMS:  budgetMS,
	}
	err := d.QueryRowContext(ctx, `
		INSERT INTO finding_dynamic_validations(task_id, finding_id, status, plan, budget_ms)
		VALUES($1, $2, 'pending', $3::jsonb, $4)
		RETURNING id, status, created_at, updated_at`,
		taskID, findingID, string(plan), budgetMS,
	).Scan(&v.ID, &v.Status, &v.CreatedAt, &v.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("创建动态验证记录失败: %w", err)
	}
	return v, nil
}

const dynamicValidationSelectCols = `
	id, task_id, finding_id, status, COALESCE(verdict, ''), container_id, image_digest,
	command_hash, COALESCE(plan, '{}'::jsonb), COALESCE(probe_traces, '[]'::jsonb),
	COALESCE(responses, '[]'::jsonb), COALESCE(evidence_refs, '[]'::jsonb),
	error, budget_ms, created_at, updated_at`

func scanDynamicValidation(scan func(dest ...any) error) (*DynamicValidation, error) {
	v := &DynamicValidation{}
	var plan, traces, responses, evidence []byte
	if err := scan(&v.ID, &v.TaskID, &v.FindingID, &v.Status, &v.Verdict, &v.ContainerID,
		&v.ImageDigest, &v.CommandHash, &plan, &traces, &responses, &evidence,
		&v.Error, &v.BudgetMS, &v.CreatedAt, &v.UpdatedAt); err != nil {
		return nil, err
	}
	v.Plan = json.RawMessage(plan)
	v.ProbeTraces = json.RawMessage(traces)
	v.Responses = json.RawMessage(responses)
	v.EvidenceRefs = json.RawMessage(evidence)
	return v, nil
}

// GetDynamicValidation returns one row or ErrDynamicValidationNotFound.
func (d *DB) GetDynamicValidation(ctx context.Context, id int64) (*DynamicValidation, error) {
	row := d.QueryRowContext(ctx, `SELECT `+dynamicValidationSelectCols+` FROM finding_dynamic_validations WHERE id=$1`, id)
	v, err := scanDynamicValidation(row.Scan)
	if err == sql.ErrNoRows {
		return nil, ErrDynamicValidationNotFound
	}
	if err != nil {
		return nil, err
	}
	return v, nil
}

// LatestDynamicValidation returns the newest run, optionally for one finding
// (findingID=0 means any finding of the task).
func (d *DB) LatestDynamicValidation(ctx context.Context, taskID, findingID int64) (*DynamicValidation, error) {
	query := `SELECT ` + dynamicValidationSelectCols + ` FROM finding_dynamic_validations WHERE task_id=$1`
	args := []any{taskID}
	if findingID > 0 {
		query += ` AND finding_id=$2`
		args = append(args, findingID)
	}
	query += ` ORDER BY id DESC LIMIT 1`
	row := d.QueryRowContext(ctx, query, args...)
	v, err := scanDynamicValidation(row.Scan)
	if err == sql.ErrNoRows {
		return nil, ErrDynamicValidationNotFound
	}
	if err != nil {
		return nil, err
	}
	return v, nil
}

// ListDynamicValidations returns a page of runs for a task, newest first.
func (d *DB) ListDynamicValidations(ctx context.Context, taskID int64, limit, offset int) ([]*DynamicValidation, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := d.QueryContext(ctx, `SELECT `+dynamicValidationSelectCols+`
		FROM finding_dynamic_validations WHERE task_id=$1
		ORDER BY id DESC LIMIT $2 OFFSET $3`, taskID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*DynamicValidation, 0, limit)
	for rows.Next() {
		v, err := scanDynamicValidation(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// MarkDynamicValidationRunning transitions a pending run to running.
func (d *DB) MarkDynamicValidationRunning(ctx context.Context, id int64) error {
	_, err := d.ExecContext(ctx, `UPDATE finding_dynamic_validations
		SET status='running', updated_at=now() WHERE id=$1`, id)
	if err != nil {
		return fmt.Errorf("更新动态验证状态失败: %w", err)
	}
	return nil
}

// FailDynamicValidation records an infrastructure failure (daemon unavailable,
// bad plan), keeping the raw error for the operator.
func (d *DB) FailDynamicValidation(ctx context.Context, id int64, errText string) error {
	_, err := d.ExecContext(ctx, `UPDATE finding_dynamic_validations
		SET status='failed', error=$2, updated_at=now() WHERE id=$1`, id, errText)
	if err != nil {
		return fmt.Errorf("记录动态验证失败原因失败: %w", err)
	}
	return nil
}

// CompleteDynamicValidation stores the daemon's raw evidence plus the computed
// verdict and moves the row to a terminal state.
func (d *DB) CompleteDynamicValidation(ctx context.Context, id int64, verdict string, traces, responses, evidence []byte, containerID, imageDigest, commandHash, errText string) error {
	if len(traces) == 0 {
		traces = []byte("[]")
	}
	if len(responses) == 0 {
		responses = []byte("[]")
	}
	if len(evidence) == 0 {
		evidence = []byte("[]")
	}
	status := DynamicValidationVerdict
	if verdict == "" {
		status = DynamicValidationFailed
	}
	_, err := d.ExecContext(ctx, `UPDATE finding_dynamic_validations
		SET status=$2, verdict=$3, probe_traces=$4::jsonb, responses=$5::jsonb,
		    evidence_refs=$6::jsonb, container_id=$7, image_digest=$8, command_hash=$9,
		    error=$10, updated_at=now()
		WHERE id=$1`,
		id, status, verdict, string(traces), string(responses), string(evidence),
		containerID, imageDigest, commandHash, errText)
	if err != nil {
		return fmt.Errorf("保存动态验证结果失败: %w", err)
	}
	return nil
}
