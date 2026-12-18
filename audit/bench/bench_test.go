//go:build bench

package bench

import (
	"os"
	"strings"
	"testing"
)

// BenchRunnerEnv points the tagged benchmark test at an ARTEX audit report.json
// produced by a real run against the corresponding target repository, e.g.
//
//	ARTEX_BENCH_REPORT=workspace/audit/42/report.json go test ./audit/bench -run TestBench -tags bench
const BenchRunnerEnv = "ARTEX_BENCH_REPORT"

// BenchRunnerDataset optionally restricts scoring to one bundled ground-truth
// set ("java-sec-code" or "fastjson-1.2.83"). Without it, the report is scored
// against every dataset — only meaningful when datasets share the same report.
const BenchRunnerDataset = "ARTEX_BENCH_DATASET"

// TestBenchGroundTruth scores the current report (ARTEX_BENCH_REPORT) against
// the bundled ground-truth sets. Without the env var (or without a target
// repository) the test skips with a reason — the fixtures are the audit
// targets themselves and are never vendored here.
func TestBenchGroundTruth(t *testing.T) {
	reportPath := os.Getenv(BenchRunnerEnv)
	if reportPath == "" {
		t.Skipf("%s unset — point it at an ARTEX audit report.json from a real run against the target repo", BenchRunnerEnv)
	}
	targetPath := os.Getenv("ARTEX_BENCH_TARGET")
	if targetPath == "" {
		t.Log("ARTEX_BENCH_TARGET unset — path normalization runs without a repo prefix")
	}
	reportPath = expandHome(reportPath)

	for _, name := range []string{"java-sec-code.json", "fastjson-1.2.83.json",
		"fixture-python-flask.json", "fixture-node-express.json", "fixture-java-resource.json"} {
		if dataset := os.Getenv(BenchRunnerDataset); dataset != "" && strings.TrimSuffix(name, ".json") != dataset {
			continue
		}
		truth, err := LoadGroundTruth(DataDir() + "/" + name)
		if err != nil {
			t.Fatalf("load ground truth %s: %v", name, err)
		}
		findings, refuted, err := LoadReportFindings(reportPath)
		if err != nil {
			t.Fatalf("load report %s: %v", reportPath, err)
		}
		result := ScoreFindings(findings, truth.Expected, targetPath)
		t.Logf("\n%s\n（该次报告共提交 findings=%d，其中 refuted=%d，未计入误报）",
			BenchmarkSummary(truth, result), len(findings)+refuted, refuted)
		t.Logf("bench %s: TP=%d FP=%d FN=%d P=%.2f%% R=%.2f%% F1=%.2f%%",
			truth.Name, result.TP, result.FP, result.FN,
			result.Precision*100, result.Recall*100, result.F1*100)
	}
}

func expandHome(path string) string {
	if len(path) > 1 && path[0] == '~' && (path[1] == '/' || path[1] == '\\') {
		if home, err := os.UserHomeDir(); err == nil {
			return home + path[1:]
		}
	}
	return path
}
