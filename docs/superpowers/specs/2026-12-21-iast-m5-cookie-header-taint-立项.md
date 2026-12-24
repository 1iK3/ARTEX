# IAST 动态验证 · M5：Cookie 与自定义 Header 污点源支持

- 状态：已实施（2026-12-24）
- 上游：M4 盲测（docs/superpowers/specs/2026-12-21-iast-m4-盲测-立项.md）发现 OWASP Benchmark 大量用例（pathtraver/crypto 等）从 **Cookie** 或**自定义 Header** 读取污点输入，而 M0-M2 的 entry 模型只支持 query/body/path/内置 header（`header:<name>` 仅单个 key，无模板头集合）→ 该类用例动态验证不可达（validation 68 not_reproduced 实证：BenchmarkTest00001 的 `request.getCookies()` 源）。
- 用户指令（2026-12-24）：继续做 cookie 污点源支持，同时举一反三适配各种自定义 header key。

## 1. 设计

### 1.1 Cookie 污点源

entry 配置新增位置类型：

```json
{"method":"POST","path":"/pathtraver-00/BenchmarkTest00001","taint_position":"cookie:<cookie-name>"}
```

- 语义：daemon 重放时把 `Cookie: <name>=<payload>` 注入请求；若已有 Cookie 头则以 `; ` 追加，避免覆盖应用既有会话 Cookie。
- baseline（无 payload）不注入该 Cookie → 服务端取默认值路径。
- 名称校验复用 RFC7230 tchar 集合（`!#$%&'*+-.^_`|~` + 字母数字），拒绝空名/非法字符。

### 1.2 自定义 Header 泛化

两个正交能力：

1. **任意 header key 的污点位置**：`"taint_position":"header:<key>"`（M0 已有）+ 值模板：
2. **请求头模板集合**：entry 新增 `headers` 映射，值支持 `$PAYLOAD` 占位符，daemon 在重放时替换为当前 payload（baseline 替换为空串）：

```json
{
  "method":"POST",
  "path":"/api/user/profile",
  "headers":{
    "Authorization":"Bearer $PAYLOAD",
    "X-Forwarded-For":"$PAYLOAD",
    "X-Custom-Trace-Id":"$PAYLOAD"
  }
}
```

覆盖业务在 Authorization / X-Forwarded-For / 自研 trace/网关头中透传输入的场景。`headers` 可与 `taint_position` 组合（如主注入点在 body，额外头携带 token 便于定位）。

## 2. 实现

| 文件 | 改动 |
|---|---|
| audit/config.go | `DynamicVerifyEntryConfig.Headers map[string]string`（json `headers`）；normalize 归一化（trim、丢空键）；validate：`query\|body\|path` 直通，其余必须 `header:<name>`/`cookie:<name>`（name 过 `headerTokenName`），headers 键校验 + 禁 CR/LF；新增 `headerTokenName(name string) bool` |
| cmd/verifier/verify.go | `buildReplayRequest`：headers 值 `$PAYLOAD` 模板替换（baseline → 空串）；`cookie:<name>` → Cookie 头注入/追加 |
| server/verifier_orchestrator.go | entry 合并逻辑带 Headers；`entryHeaders(entry)`（Content-Type + entry.Headers 合并，任务级优先）→ `EntrySpec.Headers` |
| 单测 | config_test：normalize/validate 9 负例（bare header、空名、坏名、CR/LF…）；daemon_test：`TestBuildReplayRequestCookieAndHeaderTemplates`（注入/追加/baseline/$PAYLOAD）；audit_dynamic_verify_test：plan 组装 cookie/header |

## 3. E2E 验证（OWASP Benchmark，盲测协议下唯一改动=entry 配置）

| validation | 用例 | 注入点 | 结果 | 证据 |
|---|---|---|---|---|
| 72 | BenchmarkTest00001（CWE-22） | `cookie:BenchmarkTest00001` + **GET** | partially_confirmed | 1× `Cookie.init` token 轨迹；响应恒定 1104B —— 根因：GET 命中 `doGet`（只设置回显 Cookie + include 静态页），文件读取在 `doPost` |
| **73** | 同上 + **POST** | `cookie:BenchmarkTest00001` | **confirmed** | 2× token 轨迹 `Cookie.init` → `FileInputStream.open [/app/testfiles/verifier-out/vt-*.conf]`；响应 2245B（读取 `/etc/passwd` 明文）vs 142B vs 2237B（编码遍历同样读通）；finding 327 回写 confirmed 0.95 |

- 附加：M4 已实证 `header:<name>` 类（BenchmarkTest01908 confirmed / BenchmarkTest01034 partially_confirmed）；`headers` 模板集合由单测覆盖（Authorization/X-Forwarded-For 场景）。
- 边界：Cookie 值字符集受限（RFC6265 cookie-octet，`/` 等分隔符需 URL 编码）；服务端 `URLDecoder.decode` 场景 payload 需保持明文（Benchmark 用例默认）。

### 3.1 批量复验（2026-12-24，pathtraver cookie 源 5 例）

| finding | 用例 | 入口（POST） | verdict | 关键证据 |
|---|---|---|---|---|
| 321 | BenchmarkTest00065 | `/pathtraver-00/BenchmarkTest00065` | **confirmed** | 5 token 轨迹（Cookie.init→Paths.get→Files.newInputStream/newByteChannel）；响应 2246/100/2238B |
| 327 | BenchmarkTest00001 | `/pathtraver-00/BenchmarkTest00001` | **confirmed**（M5 validation 73） | 2 token 轨迹；2245/142/2237B |
| 328 | BenchmarkTest00002 | `/pathtraver-00/BenchmarkTest00002` | partially_confirmed | 3 token 轨迹（Cookie.init→FileOutputStream.open，写路径 sink）；响应恒定 0B（写操作无响应差异，可达性已证明） |
| 336 | BenchmarkTest00953 | `/pathtraver-01/BenchmarkTest00953` | **confirmed** | 3 token 轨迹（Cookie.init→FileInputStream.open）；106/0/98B |
| 337 | BenchmarkTest00956 | `/pathtraver-01/BenchmarkTest00956` | **confirmed** | 3 token 轨迹（Cookie.init→FileInputStream.open）；106/0/98B |

- 5/5 cookie 源 finding（真值均 `pathtraver,true,CWE-22`）均获得动态证据并回写 confirmed；结果与真值一致。
- 操作方式暴露：每例需改任务配置 + 重启容器（4 次循环）→ M6 动因（见 M6 立项文档）。

## 4. 待办/遗留

- cookie 值自动 URL 编码开关（M6 候选，payload 级 `encode` 标志）。
- entry 无 per-finding 路径覆盖 —— 盲测多用例抽样需逐 case 配置（M6 候选：从 recon 路由表自动生成 entry）。
- ✅ Benchmark cookie 源用例批量复验已完成（2026-12-24）：321/328/336/337 + 327 共 5 例，3 confirmed + 1 partially_confirmed，5/5 回写 confirmed。

## 5. 提交

- M5 提交（audit/config.go + config_test + verify.go + daemon_test + orchestrator + audit_dynamic_verify_test + 本文档），推送 feat/code-audit。
