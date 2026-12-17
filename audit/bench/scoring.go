// Package bench scores ARTEX audit reports against Omni-Audit-style ground
// truth sets (java-sec-code, fastjson-1.2.83) using the exact matching
// semantics of the Omni-Audit engine benchmark (packages/engine/src/benchmark/
// scoring.ts). It is offline tooling: it never runs the audit itself.
package bench

import (
	"fmt"
	"regexp"
	"strings"
)

// ExpectedFinding is one ground-truth defect point.
type ExpectedFinding struct {
	File       string   `json:"file"`
	CWE        string   `json:"cwe"`
	Title      string   `json:"title,omitempty"`
	CWEAliases []string `json:"cweAliases,omitempty"`
	// Sites lists the concrete sink discovery points (deep-dive benchmarks).
	Sites []Site `json:"sites,omitempty"`
}

// Site is one concrete sink location inside an expected finding.
type Site struct {
	Symbol   string `json:"symbol"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Receiver string `json:"receiver,omitempty"`
}

// GroundTruth is one benchmark dataset file.
type GroundTruth struct {
	Name     string            `json:"name"`
	Repo     string            `json:"repo"`
	Language string            `json:"language"`
	Note     string            `json:"note"`
	Expected []ExpectedFinding `json:"expected"`
}

// FindingLike is the subset of an ARTEX report finding used for scoring
// (the report JSON nests findings under confirmed/candidate/design_intent).
type FindingLike struct {
	CWEID string `json:"cwe"`
	File  string `json:"path"`
	Title string `json:"title"`
}

// reportFindings mirrors the "findings" object of the ARTEX audit report JSON.
type reportFindings struct {
	Confirmed    []FindingLike `json:"confirmed"`
	Candidate    []FindingLike `json:"candidate"`
	Refuted      []FindingLike `json:"refuted"`
	DesignIntent []FindingLike `json:"design_intent"`
}

// reportJSON is the subset of the ARTEX audit report JSON needed for scoring.
type reportJSON struct {
	TaskID   int64          `json:"task_id"`
	Findings reportFindings `json:"findings"`
}

// Match is one (expected point, finding) pair.
type Match struct {
	Expected ExpectedFinding `json:"expected"`
	Finding  FindingLike     `json:"finding"`
}

// ScoreResult is the precision/recall outcome of scoring one report.
type ScoreResult struct {
	TP        int               `json:"tp"`
	FP        int               `json:"fp"`
	FN        int               `json:"fn"`
	Precision float64           `json:"precision"`
	Recall    float64           `json:"recall"`
	F1        float64           `json:"f1"`
	Matched   []Match           `json:"matched"`
	Missed    []ExpectedFinding `json:"missed"`
	Unmatched []FindingLike     `json:"unmatched"`
}

var lineNumberSuffix = regexp.MustCompile(`:\d+([-,]\d+)*$`)

// NormalizePath canonicalizes a finding/expected path: backslashes to slashes,
// strips a trailing ":line" / ":43-45" / ":267,286" suffix, strips the target
// repository prefix and leading slashes (port of scoring.ts normalizePath).
func NormalizePath(p, targetPath string) string {
	norm := strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	norm = lineNumberSuffix.ReplaceAllString(norm, "")
	target := strings.TrimRight(strings.ReplaceAll(targetPath, "\\", "/"), "/")
	if norm == target {
		norm = ""
	} else if target != "" && strings.HasPrefix(norm, target+"/") {
		norm = norm[len(target)+1:]
	}
	return strings.TrimLeft(norm, "/")
}

func pathSegments(p string) []string {
	parts := strings.Split(p, "/")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

// FileMatches reports whether the finding file and the expected file denote the
// same file: the basename must be equal and one path must be a segment-level
// suffix of the other (so "Rce.java" matches "src/main/java/.../Rce.java").
func FileMatches(findingFile, expectedFile, targetPath string) bool {
	f := pathSegments(NormalizePath(findingFile, targetPath))
	e := pathSegments(NormalizePath(expectedFile, targetPath))
	if len(f) == 0 || len(e) == 0 {
		return false
	}
	if strings.Join(f, "/") == strings.Join(e, "/") {
		return true
	}
	if f[len(f)-1] != e[len(e)-1] {
		return false
	}
	minLen := len(f)
	if len(e) < minLen {
		minLen = len(e)
	}
	for i := 1; i <= minLen; i++ {
		if f[len(f)-i] != e[len(e)-i] {
			return false
		}
	}
	return true
}

// CWEMatches reports whether the finding CWE equals the expected CWE (or one of
// its aliases), case-insensitively.
func CWEMatches(findingCWE string, expected ExpectedFinding) bool {
	f := strings.ToUpper(strings.TrimSpace(findingCWE))
	if f == strings.ToUpper(strings.TrimSpace(expected.CWE)) {
		return true
	}
	for _, alias := range expected.CWEAliases {
		if strings.ToUpper(strings.TrimSpace(alias)) == f {
			return true
		}
	}
	return false
}

// ScoreFindings scores one report against the expected points. Semantics match
// scoring.ts: every finding independently matches the first expected point with
// the same (CWE, file); one expected point may be covered by many findings;
// tp counts covered points; fp counts findings that matched no expected point.
func ScoreFindings(findings []FindingLike, expected []ExpectedFinding, targetPath string) ScoreResult {
	matched := make([]Match, 0)
	covered := make(map[int]struct{})
	for _, finding := range findings {
		for idx, exp := range expected {
			if CWEMatches(finding.CWEID, exp) && FileMatches(finding.File, exp.File, targetPath) {
				matched = append(matched, Match{Expected: exp, Finding: finding})
				covered[idx] = struct{}{}
				break
			}
		}
	}
	tp := len(covered)
	fn := len(expected) - tp
	fp := len(findings) - len(matched)
	precision := 0.0
	if len(findings) > 0 {
		precision = float64(len(matched)) / float64(len(findings))
	}
	recall := 0.0
	if len(expected) > 0 {
		recall = float64(tp) / float64(len(expected))
	}
	f1 := 0.0
	if precision+recall > 0 {
		f1 = 2 * precision * recall / (precision + recall)
	}
	missed := make([]ExpectedFinding, 0, fn)
	for idx, exp := range expected {
		if _, ok := covered[idx]; !ok {
			missed = append(missed, exp)
		}
	}
	unmatched := make([]FindingLike, 0, fp)
	for _, finding := range findings {
		hit := false
		for _, m := range matched {
			if m.Finding == finding {
				hit = true
				break
			}
		}
		if !hit {
			unmatched = append(unmatched, finding)
		}
	}
	return ScoreResult{
		TP: tp, FP: fp, FN: fn,
		Precision: precision, Recall: recall, F1: f1,
		Matched: matched, Missed: missed, Unmatched: unmatched,
	}
}

// RenderSummary renders a deterministic markdown summary of one score, suitable
// for the audit report appendix or a benchmark log.
func RenderSummary(name string, result ScoreResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "### 基准评分：%s\n", name)
	fmt.Fprintf(&b, "- TP=%d FP=%d FN=%d\n", result.TP, result.FP, result.FN)
	fmt.Fprintf(&b, "- Precision=%.2f%% Recall=%.2f%% F1=%.2f%%\n", result.Precision*100, result.Recall*100, result.F1*100)
	if len(result.Missed) > 0 {
		b.WriteString("- 漏报：\n")
		for _, missed := range result.Missed {
			fmt.Fprintf(&b, "  - %s（%s）%s\n", missed.File, missed.CWE, missed.Title)
		}
	}
	if len(result.Unmatched) > 0 {
		b.WriteString("- 误报候选：\n")
		for _, finding := range result.Unmatched {
			fmt.Fprintf(&b, "  - %s（%s）%s\n", finding.File, finding.CWEID, finding.Title)
		}
	}
	return b.String()
}
