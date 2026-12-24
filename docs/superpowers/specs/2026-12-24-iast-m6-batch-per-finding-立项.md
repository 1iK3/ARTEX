# IAST 动态验证 · M6：逐 finding 请求规格与批量复验流水线

- 状态：立项（2026-12-24）
- 动因：M5 批量复验（2026-12-24）实证——entry 是 per-CWE 静态配置，切换用例必须改任务配置 + 重启容器（4 例 4 次循环，每次 ~2-4 分钟）；盲测场景（Benchmark 268 个 pathtraver 真例 + 其余类别）需要 per-finding 请求规格；且 entry 路由/参数名靠人工从源码勘察，应自动化。
- 用户指令（2026-12-24）：批量复验顺利后继续 M6 立项。

## 1. 设计

### M6-1 per-finding entry 覆盖（核心）

`POST /api/tasks/{id}/audit/findings/dynamic-verify-batch` 请求体扩展：

```json
{
  "confirm": true,
  "findings": [
    {"id": 321, "entry": {"method":"POST","path":"/pathtraver-00/BenchmarkTest00065","taint_position":"cookie:BenchmarkTest00065"}},
    {"id": 328, "entry": {"method":"POST","path":"/pathtraver-00/BenchmarkTest00002","taint_position":"cookie:BenchmarkTest00002"}}
  ]
}
```

- 语义：`entry` 缺省时回退任务级 `dynamic_verify.entries[cwe]`（现有行为）；提供时逐 finding 覆盖，**无需改任务配置、无需重启容器**。
- 链路：orchestrator `buildVerificationPlan` 增加 per-finding entry 参数（batch 请求 → plan 的 `EntrySpec`）；daemon 无改动（plan 自带 entry）。
- 单条预览/确认（`/findings/{fid}/dynamic-verify`）同样支持请求体 `{"confirm":true,"entry":{...}}`（不破坏现有调用）。

### M6-2 请求规格自动推导（best-effort）

从 finding 静态证据推导 entry，推导结果写入 plan `notes` 供复核，人工可覆盖：

1. **参数名**：从 `code_evidence.source`/`trace`/`sink_sites` 源码行文本提取 —— `request.getParameter("x")` → query `x`；`request.getHeader("x")` → header `x`；`request.getCookies()` 邻近 `getName().equals("x")` / `new Cookie("x", ...)` → cookie `x`；`getParameterValues` 同参数。
2. **路由**：从同文件 servlet 注解（`@WebServlet("/path")`、Spring `@RequestMapping`/`@GetMapping`）解析；文件内无注解时用 CodeGraph 的 callers/注释回退；失败则降级 CWE 默认 entry（现状），并在 notes 标注 `derived:false`。
3. **方法**：注入发生在 `doPost`/`doGet` 判定——默认 POST（Benchmark 实证 doPost 才是主 sink 路径），GET 变体作为候选 2 次尝试（若首次 verdict 为 not_reproduced 且存在 doGet 分支，自动以 GET 复跑一次）。

### M6-3 批量执行与聚合

- batch 串行执行（daemon 单并发锁不变），逐 finding 独立 verdict；
- 响应聚合：`results[]`（per-finding verdict + 证据计数 + 耗时）+ `summary`（四态计数、总耗时、失败原因 top）；
- 全部写入 `finding_dynamic_validations`，报告动态章节照常增量。

### M6-4 payload 编码开关

- payload 元数据 `encode: "url"` → daemon 注入前 URL 编码（cookie 值含 `/` 等 RFC6265 分隔符场景；配合服务端 `URLDecoder.decode` 用例）；默认关闭（Benchmark 明文路径不受影响）。

### M6-5 报告与文档

- 报告动态章节补充 batch 元数据（batch_id/请求数）；文档（本立项 + M5 回链）。

## 2. 里程碑与验收

| # | 内容 | 验收 |
|---|---|---|
| M6-1 | per-finding entry（batch + 单条）实现 + 单测 | 两种入口均可用；无 entry 时行为与 M5 完全一致（回归） |
| M6-2 | 自动推导（参数名/路由/方法）+ 降级 + notes | 5 个 Benchmark cookie 用例推导正确（00065/00002/00953/00956/00001）；降级路径有单测 |
| M6-3 | 批量聚合响应 | 一次调用返回 5 例四态分布 + 汇总 |
| M6-4 | payload encode 开关 + 单测 | cookie 值 URL 编码往返正确 |
| M6-5 | E2E + 文档 + 回归 + 提交推送 | 单次 batch 完成 5 cookie + 2 header 用例，**零容器重启**；全量 go test 绿 |

## 3. 风险与对策

- 自动推导误判 → 显式 entry 优先 + notes 标注 `derived` 状态 + 四态可申诉（已有）。
- 批量耗时（串行 ~1-2min/例）→ 预算 capping（budget.timeout_s）+ 汇总耗时展示；并发留 M7。
- 容器重启历史负担 → M6-1 起配置一律来自请求体，不再依赖任务级 entries 变更。

## 4. 提交

- M6 提交（audit/config.go、server/audit_dynamic_verify.go + test、server/verifier_orchestrator.go、server/verifier_derive.go + test、cmd/verifier/verify.go + test、verifier/types.go、本立项文档）→ 推送 feat/code-audit。

## 5. 实施记录（2026-12-24）

### 5.1 落地

- **M6-1 per-finding entry**：`buildVerificationPlan(taskID, finding, auditConfig, entryOverride)` 第 4 参；`resolveDynamicVerifyEntry` 优先级 = 请求体 entry > 任务级 `entries[cwe]` > 自动推导 > 内置模板，推导结果写入 plan notes；batch 请求体 `findings:[{id,entry}]`、单条请求体 `{confirm,entry,wait}`；**零容器重启**。
- **M6-2 自动推导**（`server/verifier_derive.go`）：读 finding 源码文件（`cfg.LocalPath+CodePath`，≤256KB），正则提取 `@WebServlet`/Spring `@*Mapping` 路由、`getName().equals("x")`/`new Cookie("x",…)` → cookie 源、`getHeader("x")` → header 源、`getParameter("x")` → query 源；`doPost`→POST / `doGet`→GET / 默认 POST；无注解 → 降级内置模板并标注。推导状态在 plan notes 可复核，人工 entry 永远优先。
- **M6-3 批量聚合**：batch `wait:true` 同步返回 per-finding verdict + 汇总（脚本端计时 145s/7 例）；`waitDynamicValidation` 轮询 2s，预算 `timeout_s+120s`，超时 504。
- **M6-4 payload encode**：`Payload.Encode∈{"","url"}`，daemon 注入前 `url.QueryEscape`（body/header/cookie 通道；query 通道恒转义），`ValidateDynamicVerifyEntryConfig` 校验。

### 5.2 E2E 结果（OWASP Benchmark 任务 122，零配置零重启）

单次 batch（findings 321/325/327/328/329/336/337，全部 entry 自动推导，无任务级 entries）：

| finding | 推导 entry | verdict |
|---|---|---|
| 321 (00065) | POST /pathtraver-00/BenchmarkTest00065 cookie:BenchmarkTest00065 | confirmed（44,505 traces，3 responses） |
| 325 (01908) | POST /pathtraver-02/BenchmarkTest01908 header:BenchmarkTest01908 | confirmed |
| 327 (00001) | POST /pathtraver-00/BenchmarkTest00001 cookie:BenchmarkTest00001 | confirmed |
| 328 (00002) | POST /pathtraver-00/BenchmarkTest00002 cookie:BenchmarkTest00002 | partially_confirmed（sink 命中 token，响应恒定） |
| 329 (01034) | POST /pathtraver-01/BenchmarkTest01034 header:BenchmarkTest01034 | partially_confirmed（同上） |
| 336 (00953) | POST /pathtraver-01/BenchmarkTest00953 cookie:BenchmarkTest00953 | confirmed |
| 337 (00956) | POST /pathtraver-01/BenchmarkTest00956 cookie:BenchmarkTest00956 | confirmed |

- 5 cookie + 2 header 用例，7 例 145s（~20s/例，独立容器），全部回写 confirmed 0.95/0.97 + `dynamic_validations` 回链（78-84）。
- 对比 M5 流程（4 例 4 次改配置 + 重启容器，每次 ~2-4 分钟）：**M6 单次调用零重启**，推导正确率 7/7。
- 全量回归 go test ./... 绿；提交推送 feat/code-audit。

### 5.3 遗留

- cookie/header 源之外的通道（如 `getParameterValues` 数组注入、`X-Forwarded-*` 等中间件头）暂用显式 entry 覆盖；
- 四态分布中 partially_confirmed（响应恒定用例）可申诉为 confirmed（已有手动端点）；并发执行留 M7。
