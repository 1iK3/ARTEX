# audit/bench — 基准评分

离线评分工具：把 ARTEX 审计报告（`report.json`）与 Omni-Audit 靶场期望清单对比，
输出 `TP/FP/FN/precision/recall/F1` 与逐点命中表。匹配语义与 Omni-Audit
`packages/engine/src/benchmark/scoring.ts` 完全一致（路径段级后缀匹配 + CWE 别名匹配）。

## 数据来源

- `data/java-sec-code.json`：37 个期望点，靶场 https://github.com/JoyChou93/java-sec-code
- `data/fastjson-1.2.83.json`：4 个期望点（含 sites），靶场 https://github.com/alibaba/fastjson (tag 1.2.83)
- `data/fixture-*.json`：3 组内置夹具（`docs/audit-benchmarks/fixtures/` 与 `workspaces/java-resource`）的期望点，
  用于 E2E：真实审计 `python-flask`/`node-express`/`java-resource` 后直接对报告评分。

前两者来自 Omni-Audit `docs/benchmarks/`（2026-08 校验版），原始出处见各文件 `repo` 字段。
靶场代码库**不随本包分发**：跑分前请先检出对应靶场（内置夹具除外）。

## 用法

单测（总是跑）：

```sh
go test ./audit/bench
```

真实跑分（需要一次针对靶场的真实审计产物）：

```sh
# 1) 用 code_audit 审计靶场，取得 tasks/<id>/audit/report.json
# 2) 评分（target 为靶场在磁盘上的绝对路径，用于剥离路径前缀）
ARTEX_BENCH_REPORT=.../report.json ARTEX_BENCH_TARGET=/path/to/java-sec-code \
  go test ./audit/bench -run TestBenchGroundTruth -tags bench -v
```

未设置 `ARTEX_BENCH_REPORT` 时该用例 skip 并说明原因。

默认会把同一份报告对全部数据集评分（仅当数据集共享报告时才有意义）；
单数据集跑分用 `ARTEX_BENCH_DATASET=java-sec-code`（或 `fastjson-1.2.83`/`fixture-python-flask` 等）限定：

```sh
ARTEX_BENCH_REPORT=.../report.json ARTEX_BENCH_DATASET=java-sec-code \
  ARTEX_BENCH_TARGET=/path/to/java-sec-code \
  go test ./audit/bench -run TestBenchGroundTruth -tags bench -v
```

## 评分口径

- 只统计 `confirmed + candidate + design_intent` 三类 finding；`refuted` 不计入误报。
- 同一期望点可被多个 finding 命中（同文件同 CWE 的多 sink 实例均算真阳性）。
- `tp` = 被覆盖的期望点数；`fp` = 未命中任何期望点的 finding 数；`fn` = 漏报期望点数。
- 误报/漏报明细输出为 markdown，可直接贴入审计报告附录用于 precision/recall 追踪。

## CWE 口径

与审计报告一致（报告 JSON 顶层 `cwe_semantics` 字段）：**严格 CWE 语义**。

- CWE-78 仅指经由 shell 求值的命令注入（exec/子进程调用参数含 shell 元字符或命令拼接）；
  仅参数注入（argv 注入、无 shell 求值）**不计为 CWE-78**——期望清单按此标注，
  报告侧引擎保持原生检测不变，由报告层/本基准的标注口径对齐。
- 其余 CWE 按 MITRE 定义标注；`cwe_aliases` 只用于归一化（如 JWT 工具 CWE-347 ↔ 798/327/330），不改判定。
- 判定某一期望点是否需要精确 sink 行：含 `sites` 的期望点要求报告 finding 的
  `sink.line` 命中其一（其余期望点仅要求同文件同 CWE）。

## IAST 动态验证口径（M1）

- bench 评分仍以**静态判定**为准：`LoadReportFindings` 只读报告 finding 的
  `cwe + path`（含 `sites` 时再加 `sink.line`），不消费 `dynamic_verification` 章节，
  因此 IAST 结论**不并入 bench 的 P/R**——静态与动态两套证据保持独立可比。
- IAST 结论的权威记录：`finding_dynamic_validations` 表（原始 trace/响应/verdict）+ 报告
  JSON `dynamic_verification` 章节（每任务最新 100 条）+ finding `code_evidence.dynamic_validations`
  回链（最新 8 个验证记录 id）。四态含义见 2026-12-21 IAST M0 立项 §6。
- 示例（2026-12-22 真实应用 E2E，task 118 / java-sec-code）：CWE-89 finding 290
  （`SQLI.java:67`）静态 confirmed 0.95 → 动态验证 validation 24/25 confirmed
  （sink 命中 token 且响应差异 20B→36B）；报告 `dynamic_verification` 共 16 条四态记录。

