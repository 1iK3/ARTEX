package bench

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// LoadGroundTruth reads a benchmark ground-truth JSON file
// (audit/bench/data/*.json, Omni-Audit docs/benchmarks format).
func LoadGroundTruth(path string) (GroundTruth, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return GroundTruth{}, err
	}
	var truth GroundTruth
	if err := json.Unmarshal(raw, &truth); err != nil {
		return GroundTruth{}, fmt.Errorf("parse ground truth %s: %w", path, err)
	}
	return truth, nil
}

// LoadReportFindings reads an ARTEX audit report.json and flattens its findings
// (confirmed, candidate and design_intent; refuted findings never count against
// precision). The refuted count is returned so callers can report it.
func LoadReportFindings(path string) ([]FindingLike, int, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, err
	}
	var report reportJSON
	if err := json.Unmarshal(raw, &report); err != nil {
		return nil, 0, fmt.Errorf("parse report %s: %w", path, err)
	}
	findings := make([]FindingLike, 0,
		len(report.Findings.Confirmed)+len(report.Findings.Candidate)+len(report.Findings.DesignIntent))
	findings = append(findings, report.Findings.Confirmed...)
	findings = append(findings, report.Findings.Candidate...)
	findings = append(findings, report.Findings.DesignIntent...)
	return findings, len(report.Findings.Refuted), nil
}

// RunReportScores loads the report and the ground truth and scores it.
// targetPath is the absolute repository root the report was produced from
// (used only to normalize path prefixes); pass "" when unknown.
func RunReportScores(truthPath, reportPath, targetPath string) (GroundTruth, ScoreResult, error) {
	truth, err := LoadGroundTruth(truthPath)
	if err != nil {
		return GroundTruth{}, ScoreResult{}, err
	}
	findings, _, err := LoadReportFindings(reportPath)
	if err != nil {
		return truth, ScoreResult{}, err
	}
	return truth, ScoreFindings(findings, truth.Expected, targetPath), nil
}

// DataDir is the ground-truth directory, relative to the audit/bench package
// directory (the working directory of `go test ./audit/bench`).
func DataDir() string {
	return "data"
}

// BenchmarkSummary renders a full markdown block: table plus per-case detail.
func BenchmarkSummary(truth GroundTruth, result ScoreResult) string {
	var b strings.Builder
	b.WriteString(RenderSummary(truth.Name, result))
	b.WriteString("\n- 靶场：" + truth.Repo + "\n")
	b.WriteString("- 期望点数：" + fmt.Sprint(len(truth.Expected)) + "；提交 findings：" + fmt.Sprint(len(result.Matched)+result.FP) + "\n")
	if len(result.Matched) > 0 {
		b.WriteString("- 命中明细：\n")
		for _, m := range result.Matched {
			fmt.Fprintf(&b, "  - %s（%s）→ %s\n", m.Expected.File, m.Expected.CWE, m.Finding.File)
		}
	}
	return b.String()
}
