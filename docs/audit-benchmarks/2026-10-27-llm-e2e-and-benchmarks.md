# 2026-10-27 LLM 端到端与基准回归记录

## 环境

- PostgreSQL 16.15（便携版，`localhost:55432`）。
- LLM：DeepSeek Anthropic-compatible endpoint，模型 `deepseek-chat`，非流式。
- ARTEX：`feat/code-audit` 分支，工作区含 2026-10-27 多轮补扫改动。
- 输入源：本地目录、zip 上传、Git（本地 smart HTTP，同一 Java 夹具）。

## 端到端结果

| 任务 | 源类型 | 状态 | 耗时 | 确认 | 反驳 | 调用数 | Input tokens | Output tokens | Cache read | Ground-truth 命中 |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| #1 | local | done | 324s | 2 | 0 | 124 | 1,507,222 | 59,527 | 1,388,416 | 2/2 |
| #2 | zip | done | 88s | 1 | 1 | 88 | 838,393 | 30,250 | 756,224 | 1/2 |
| #4 | git | done | 129s | 2 | 0 | 126 | 1,277,831 | 40,824 | 1,154,560 | 2/2 |

### 说明

- 任务 #2 的 `CWE-78` 命令注入被 worker 反驳；`CWE-89` SQL 注入确认。
- 任务 #1 与 #4 均确认 `CWE-89` 和 `CWE-78`。
- Git 源首次尝试 dumb HTTP 失败（不支持 shallow clone），改用 smart HTTP 后通过。
- 全部任务报告均可通过 `/api/tasks/{id}/audit/report` 下载，未观察到 SQL 错误或死锁。

## 三语言基准回归

| 任务 | 语言/夹具 | 状态 | 耗时 | 确认 | 反驳 | 调用数 | Input tokens | Output tokens | Cache read | Ground-truth 命中 |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| #5 | Java Spring | done | 112s | 2 | 0 | 110 | 950,050 | 30,100 | 835,712 | 2/2 |
| #6 | Python Flask | done | 237s | 3 | 0 | 172 | 2,227,297 | 85,501 | 2,065,792 | 2/2 |
| #7 | Node Express | done_with_gaps | 257s | 1 | 1 | 162 | 1,998,707 | 82,861 | 1,838,592 | 1/2 |

### 说明

- Java 夹具命中 `CWE-89` 与 `CWE-78`。
- Python 夹具命中 `CWE-22`（同一缺陷重复报告 2 条）与 `CWE-918`。
- Node 夹具命中 `CWE-78`；`CWE-1321` 原型污染被 worker 反驳，任务以 `done_with_gaps` 收尾。**修正：该判定为误反驳**——`JSON.parse` 产出的 `__proto__` 是自有可枚举键，for..in 递归合并可达 `Object.prototype`，属真实漏洞（基准命中应为 2/2）。A2 已落地对策：prescan 新增 `proto-pollution-forin-merge` 模式检查（pattern_evidence 站点强制复核）+ code_worker 提示注入 CWE-1321 复核清单（污染可达即 confirmed、反驳须附代码证据）。
- Node 任务仍有非必需阶段未完成，报告披露缺口。

## 结论

- 本地、zip、Git 三种输入源均已打通真实 LLM 端到端链路。
- Java、Python、Node 基准至少各命中 1 个真实漏洞，满足基准回归验收。
- 需要后续修复/观察：Python 重复报告（A1 已修，按缺陷合并）；Node 原型污染判定偏差（A2 已修，见上）；zip 源命令注入被反驳。
- 归档/恢复尚未实现，是下一优先级任务。

## 2026-12-17 地面真值复核（P0 阶段）

逐行复核三个 CWE-78/1321 判定（fixtures 目录内代码）：

- **Java GT-2（`Runtime.getRuntime().exec("ping -c 1 " + host)`）：反驳正确，非命令注入。**
  `Runtime.exec(String)` 按空白切分后直接 `execvp`/`CreateProcess`，**不经 `/bin/sh -c`**；
  `host=1.1.1.1; id` 只会成为 ping 的普通参数，`;`、`&`、`|` 均不生效。最多是参数注入
  （如 `-t` 滥用），不构成 CWE-78。zip 任务 #2 计 1/2 是正确安全结论；夹具注释
  "GT-2 (CWE-78)" 系误标，已改为"参数注入（无 shell，不可执行命令）"。
  若希望该点成为真实 CWE-78 靶点，需改为 `new String[]{"/bin/sh","-c","ping -c 1 "+host}`。

- **Node GT-1（`exec(\`ping -c 1 ${req.query.host}\`)`）：确认正确，真实命令注入。**
  `child_process.exec` 恒以 `/bin/sh -c <串>` 执行，模板字符串直接拼接进 shell 命令，
  `host=1.1.1.1; id` 可执行任意命令。A2 的 `process-exec-with-input` 检查现会为该 exec
  站点产出 pattern_evidence（同行动态模板/字符串拼接）。

- **Node GT-2（`merge(cfg, req.body)`，CWE-1321）：真实原型污染，原反驳为误判。**
  `express.json()` 走 `JSON.parse`，产出的 `__proto__` 是**自有可枚举键**；for..in 递归合并
  把 `target["__proto__"] || {}`（即 `Object.prototype`）当普通对象递归写入，
  `Object.prototype` 被污染。A2 已落地 pattern_evidence + 复核清单。

结论：Node 夹具 2/2 成立；Java 夹具 CWE-78 应移出可利用清单（或按上法改造为显式 shell）。

