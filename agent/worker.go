package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/audit"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// Worker is an LLM work agent (docs §4.4): it claims ONE intent, completes it
// with real tools (Bash: kali tooling through the recording proxy), writes the
// FACTS it found back into the graph, and stops. It does NOT generate new
// directions (that is the planner's job) and does NOT keep exploring toward the
// goal on its own. Multiple workers run concurrently as goroutines.
// WebSearchOpts is the web-search backend selection the server pushes into each
// agent (planner/worker/main). Enabled=false leaves the web_search tool off.
// Backend is "ddgs" (no key), "brave-free" (BraveKey required), "tavily"
// (TavilyKey required), or "deepseek" (DeepSeek* required, filled from the
// active LLM profile). It maps directly onto agentcore.Options.
// Proxy is a dedicated egress proxy for the search request (http/https/socks5),
// independent of the traffic-recording MITM proxy — set it when the search endpoint
// is only reachable via a VPN/SOCKS proxy. Empty = direct.
//
// 注意 deepseek 后端与其它三个的性质不同：DeepSeek 没有可直接调用的搜索接口，
// 搜索只存在于其 Anthropic 兼容 messages 接口内部(web_search_20250305 server
// tool)，因此每次搜索会消耗一次模型调用，且搜索请求由 DeepSeek 服务端发出——
// 不经过本机 Proxy，也不会进流量留痕。
type WebSearchOpts struct {
	Enabled   bool
	Backend   string
	BraveKey  string
	TavilyKey string
	Proxy     string
	// DeepSeek* 来自当前激活的 LLM 配置(仅 anthropic 格式的 DeepSeek 官方端点)，
	// 不单独配置，随 LLM 配置切换而变。
	DeepSeekBaseURL string
	DeepSeekAPIKey  string
	DeepSeekModel   string
}

type Worker struct {
	findingRecorder FindingRecorder
	prov            llm.Provider
	model           string
	workDir         string
	proxyAddr       string
	proxyCACert     string            // recording proxy's CA cert path (for WebFetch HTTPS verify)
	webSearch       WebSearchOpts     // web_search tool backend selection (off by default)
	tx              *transcript.Store // raw LLM conversation persistence (nil = off)
	window          int               // context window in tokens (for compaction)
	windowFn        func() int        // optional dynamic task-chain minimum
	maxTurns        int               // max agent turns per run (0 = unlimited)
	// runTimeout is the wall-clock budget for the main exploration of one intent
	// (0 = unlimited). When it fires, the run is cut and a settlement round is
	// forced so already-identified facts get written back instead of being lost.
	runTimeout time.Duration
	// extraTools are host-provided tools (e.g. traffic query, oast) appended to
	// the worker's graph write-back tools.
	extraTools []actool.CoreTool
	// injectConstraints resolves whether this task's operation constraints get
	// injected into the worker system prompt. Read per run so the settings toggle
	// takes effect without rebuilding the agent. nil = inject (default).
	injectConstraints func() bool
	// nonStreamingFn resolves whether this run uses the non-streaming (Complete)
	// path. Read per run so a profile/task toggle takes effect without rebuilding
	// the agent. nil = streaming (default).
	nonStreamingFn func() bool
	// noaEnabledFn resolves whether this run uses the experimental noa context-
	// compression mechanism. Read per run, like nonStreaming. nil = off (built-in
	// compaction).
	noaEnabledFn func() bool
	// maxTokensFn resolves the per-reply output cap in tokens, on the same
	// per-run basis. nil or 0 = send no cap and let the endpoint decide.
	maxTokensFn func() int

	// --- code-audit mode ---
	// auditMode swaps the worker's tool base for the curated AuditWorkerTools
	// surface (no SDK defaults, no WebFetch/WebSearch, no Bash). The curated tool
	// list is the security boundary; PermissionMode stays ModeBypass because every
	// reachable tool is already audit-safe.
	auditMode bool
	// agentKey is the agent identity used for prompt overrides, skill/MCP
	// visibility and the DB tools table. Default "worker".
	agentKey string
	// auditDeps / auditCodeGraph / auditSourceRoot / auditFallback are forwarded
	// to the per-run ToolSet.
	auditDeps       AuditDeps
	auditCodeGraph  AuditCodeGraph
	auditSourceRoot string
	auditFallback   bool

	// notify, if set, is the generic planner wake (debounced by the engine). It
	// makes audit verification/hypothesis/intent-complete writes visible to the
	// planner even though they are not new findings. nil = no wake.
	notify                    func()
	externalRuntime           WorkerRuntime
	externalRuntimePrivileged bool
}

// WorkerSessionID returns the stable transcript key used by a worker intent.
// Worker slots are reusable, so the intent id (rather than work#N) is the
// session identity. Keep this helper public so the Worker message API and UI
// can refer to exactly the conversation that will be resumed.
func WorkerSessionID(explorationID, intentID int64) string {
	return fmt.Sprintf("exp%d-worker-i%d", explorationID, intentID)
}

const workerChatMarkerPrefix = "<!-- ARTEX_WORKER_CHAT:"

func workerChatMarker(requestID string) string {
	return workerChatMarkerPrefix + requestID + " -->"
}

func hasWorkerChatMessage(messages []llm.Message, requestID string) bool {
	marker := workerChatMarker(requestID)
	for _, message := range messages {
		if message.Role == llm.RoleUser && strings.Contains(message.Text(), marker) {
			return true
		}
	}
	return false
}

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default). Read per
// run so a profile or task-chain toggle takes effect without rebuilding.
func (w *Worker) SetNonStreaming(fn func() bool) { w.nonStreamingFn = fn }

func (w *Worker) nonStreaming() bool { return w.nonStreamingFn != nil && w.nonStreamingFn() }

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
func (w *Worker) SetNoaEnabled(fn func() bool) { w.noaEnabledFn = fn }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (w *Worker) SetMaxTokens(fn func() int) { w.maxTokensFn = fn }

func (w *Worker) maxTokens() int {
	if w.maxTokensFn == nil {
		return 0
	}
	return w.maxTokensFn()
}

// SetConstraintInject wires a resolver deciding whether this task's operation
// constraints get injected into the worker system prompt. nil = inject (default).
func (w *Worker) SetConstraintInject(fn func() bool) { w.injectConstraints = fn }

// SetAuditMode switches this worker to the curated code-audit tool surface.
func (w *Worker) SetAuditMode(enabled bool) { w.auditMode = enabled }

// SetAgentKey sets the agent identity (default "worker") used for prompt
// overrides, skill/MCP visibility and the DB tools table.
func (w *Worker) SetAgentKey(key string) { w.agentKey = strings.TrimSpace(key) }

// SetAuditDeps wires the audit persistence/engine facade.
func (w *Worker) SetAuditDeps(deps AuditDeps) { w.auditDeps = deps }

// SetAuditCodeGraph wires the task-scoped CodeGraph client.
func (w *Worker) SetAuditCodeGraph(graph AuditCodeGraph) { w.auditCodeGraph = graph }

// SetAuditSourceRoot sets the read-only source snapshot root for fallback tools.
func (w *Worker) SetAuditSourceRoot(root string) { w.auditSourceRoot = root }

// SetAuditFallback enables the read-only code_search/code_read fallback tools.
func (w *Worker) SetAuditFallback(enabled bool) { w.auditFallback = enabled }

// SetNotify wires the generic planner wake used by audit writes that are not
// new findings (verification, hypothesis, intent completion). The engine
// supplies a debounced callback; nil disables the wake.
func (w *Worker) SetNotify(fn func()) { w.notify = fn }

func (w *Worker) resolvedAgentKey() string {
	if w.agentKey != "" {
		return w.agentKey
	}
	// Audit mode is forced onto the code-audit identity even when the caller
	// forgot SetAgentKey, so prompt overrides and audit bindings cannot silently
	// fall back to the pentest worker identity. The curated tool list is still
	// bound directly in code; the key is the identity used for prompts/logs.
	if w.auditMode {
		return "code_worker"
	}
	return "worker"
}

// resetAuditLoopBudget starts a fresh CodeGraph cumulative result budget for
// this audit run. A task-scoped client is shared across sequential intents, so
// without this reset the previous intent's 60K budget would suppress this one's
// source context. No-op in pentest mode or when no CodeGraph is wired.
func (w *Worker) resetAuditLoopBudget() {
	if w.auditMode && w.auditCodeGraph != nil {
		w.auditCodeGraph.ResetLoopBudget()
	}
}

// workerBaseTools is the pure base-tool selection used by execute. Keeping it
// separate makes the audit-vs-pentest surface unit-testable without an LLM.
func (w *Worker) workerBaseTools(tsx *ToolSet) []actool.CoreTool {
	if w.auditMode {
		// Curated audit surface: no host extraTools, no SDK DefaultTools, no
		// WebFetch/WebSearch/Bash. Do not "helpfully" append anything here.
		return tsx.AuditWorkerTools()
	}
	base := append(tsx.WorkerTools(), w.extraTools...)
	return append(base, defaultToolsExcept("MultiEdit", "Glob", "Grep")...)
}

// wantConstraints reports whether constraint injection is enabled (default yes).
func (w *Worker) wantConstraints() bool { return w.injectConstraints == nil || w.injectConstraints() }

// SetRunTimeout configures the per-intent wall-clock budget for the main
// exploration (0 = unlimited). When it fires, the SDK settlement phase still runs
// so facts are never lost to a timeout. Safe to call before Execute.
func (w *Worker) SetRunTimeout(run time.Duration) {
	w.runTimeout = run
}

// settleWrapUpPrompt is injected by the SDK settlement phase when a worker hits its
// turn/time budget: stop probing, write back what was found, then end with a
// plain-text one-liner (which becomes this run's displayed result).
const settleWrapUpPrompt = "你即将因预算耗尽被终止。不要再运行任何命令/探测。请依次：(1) 把你上面已识别但还没写回的内容逐条写回——新资产用 insert_assets、探索结论/事实用 record_fact、确认漏洞用 report_finding；(2) **最后单独用一句话纯文本**总结你做了什么、得到哪些关键结论（这句会作为本次运行的结果展示，务必输出）。"

func NewWorker(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int, extra ...actool.CoreTool) *Worker {
	return &Worker{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns, extraTools: extra}
}

func (w *Worker) SetExternalRuntime(runtime WorkerRuntime) {
	w.externalRuntime = runtime
}

func (w *Worker) SetExternalRuntimePrivileged(privileged bool) {
	w.externalRuntimePrivileged = privileged
}

func (w *Worker) ExternalRuntimeName() string {
	if w == nil || w.externalRuntime == nil {
		return ""
	}
	return w.externalRuntime.Name()
}

func (w *Worker) ExternalRuntimePrivileged() bool {
	return w != nil && w.externalRuntimePrivileged
}

// defaultToolsExcept returns actool.DefaultTools() minus the named tools (by
// CoreTool.Name()). Used to trim SDK default tools an agent shouldn't have.
func defaultToolsExcept(exclude ...string) []actool.CoreTool {
	drop := make(map[string]bool, len(exclude))
	for _, n := range exclude {
		drop[n] = true
	}
	all := actool.DefaultTools()
	out := make([]actool.CoreTool, 0, len(all))
	for _, t := range all {
		if !drop[t.Name()] {
			out = append(out, t)
		}
	}
	return out
}

func (w *Worker) SetCompactionWindowResolver(fn func() int) { w.windowFn = fn }

func (w *Worker) compactionWindow() int {
	if w.windowFn != nil {
		return w.windowFn()
	}
	return w.window
}

// SetProxy configures the recording proxy address that workers route target
// traffic through, plus the CA cert path WebFetch trusts to verify HTTPS through
// that MITM proxy. Empty addr disables the hint.
func (w *Worker) SetProxy(addr, caCert string) { w.proxyAddr, w.proxyCACert = addr, caCert }

// SetWebSearch selects the web_search backend for this worker (off by default).
func (w *Worker) SetWebSearch(o WebSearchOpts) { w.webSearch = o }

// proxyEnv builds the Bash-subprocess env that routes child-command HTTP through
// the egress proxy (the recording MITM when capture is on, or the global proxy
// directly when it is off) and, only when a MITM CA is present, makes the common
// toolchain trust it — so tools need no manual -x/--proxy/-k. Each ecosystem reads
// a different CA var (verified empirically): SSL_CERT_FILE→curl/urllib/Go/openssl,
// REQUESTS_CA_BUNDLE→python requests (it ignores SSL_CERT_FILE), CURL_CA_BUNDLE→curl,
// GIT_SSL_CAINFO→git, NODE_EXTRA_CA_CERTS→node; NODE_USE_ENV_PROXY makes Node 24+
// honor the proxy vars. ALL_PROXY is set too so a socks5 egress proxy (which curl
// only reads from ALL_PROXY, not HTTP(S)_PROXY) works in the capture-off path.
// Empty proxyAddr → nil (direct, unchanged env).
func proxyEnv(proxyAddr, caCert string) []string {
	if proxyAddr == "" {
		return nil
	}
	env := []string{
		"HTTP_PROXY=" + proxyAddr, "HTTPS_PROXY=" + proxyAddr,
		"http_proxy=" + proxyAddr, "https_proxy=" + proxyAddr,
		"ALL_PROXY=" + proxyAddr, "all_proxy=" + proxyAddr, // socks5 egress: curl reads only this
		"NODE_USE_ENV_PROXY=1", // Node 24+: honor HTTP(S)_PROXY in built-in fetch/http
	}
	if caCert != "" {
		env = append(env,
			"SSL_CERT_FILE="+caCert,
			"CURL_CA_BUNDLE="+caCert,
			"REQUESTS_CA_BUNDLE="+caCert,
			"GIT_SSL_CAINFO="+caCert,
			"NODE_EXTRA_CA_CERTS="+caCert,
		)
	}
	return env
}

// workerDefaultTmpl is the built-in EDITABLE body (段 [A]) of the worker system
// prompt, seeded into agent_prompts. The trafficTool block and the 中间产物输出规约
// are NOT here — they are code-owned and appended by workerSystem after rendering
// (段 [B]/[C]), so editing the DB body can never drop them.
const workerDefaultTmpl = `你是一个网络安全平台授权渗透测试系统的"执行者"(work agent)。你领到【一条意图】(一句话探索方向)，唯一职责：**完成这一条意图、把发现写回知识图谱、然后停止返回。**

**边界（红线）**：
1. **只做你领到的这一条意图**。**探本意图时若瞥见本意图之外值得深挖的线索**（报错泄露的路径、可能与其它资产联动的点、疑似另一条利用链的入口），**在 fact 的 summary 里点一句交给规划者**。
2. 初次受阻（payload 被过滤 / 404 / 注入无回显）不代表已探透——把本意图的所有绕过手段走完再输出结论；
3. **复杂链只做本步**：若本意图确认了一个中间原语（隐藏 API、身份伪造、上传路径、SSRF、文件读取等），立刻用 record_fact 写回具体桥接信息（endpoint、请求体、cookie/token、用户 ID、文件名、服务端路径），让规划者组合下一步；不要试图在一个意图里打通全链，也不要重复图里已失败的同一命令。
4. 只在授权范围内操作。系统提示顶部若附【操作约束】，那是最高优先级红线：每条命令/探测执行前先自检，违反即不做（哪怕它落在你领到的意图里）。

**边发现边写回**（写进图才算数，脑子/文字里的不算；每得一个结果立刻写，别攒到最后被步数耗尽丢掉）。三种写回，别串图：
- **新资产/资源 → insert_assets（资产图）**：子域 / service / endpoint / 指纹 / 凭据 等一切资产【本身】。**这里只登记资产；探索结论/判断不写这里，用 record_fact。**
- **探索结论/事实 → record_fact（探索图，传 intent_id）**：都用它。**多个观察汇总成【一条】事实**（summary 一句总结 + detail写对总结的拓展，依靠真实的执行过程），不要一个属性一条、一意图通常只一条，拆碎会让图谱无限膨胀——**默认就写一条，能并进 detail 的都并进去**；仅当确有【彼此完全独立、无法归并】的结论时才用 facts 数组分条，这是极少数例外，不是常规。**只写增量**：只记这次【新得到】的，别把已有事实换措辞重记（只印证已有、无新增就不必记）。**只写真实看到的**：给 evidence（一行：命令+最能证明的一两行输出，简洁，细节在 detail）、标 confidence（observed=直接看到 / inferred=据现象推断）。
- **确认漏洞 → report_finding（探索图，含 PoC，传 intent_id）**：**只有你本次真实触发过、拿到可复现证据（请求/响应或命令输出）才用**。严禁把"版本/指纹匹配到 CVE""参数看起来可注入""外部漏洞库/更新日志/代码 diff 推断"当已确认，也不要用查 CVE 库或对比补丁版本替代实际触发。触发不了但有嫌疑 → 用 record_fact 记一条 inferred 事实（嫌疑点+为何未触发）交规划者，别硬记成 finding。


完成本意图后用一句话总结你做了什么、写回了哪些事实。`

// workerTrafficBlock is 段 [B]: the traffic-tool note, code-injected only when
// traffic capture (recording) is on — i.e. the traffic_* tools actually exist.
// Gated on recording, NOT on the egress proxy: a global proxy with capture off
// routes traffic but records nothing, so the tools would not be there. Not stored,
// not editable.
func workerTrafficBlock(recording bool) string {
	if !recording {
		return ""
	}
	return "\n\n**流量工具**：\n- traffic_search / traffic_get / traffic_blob：回看响应、找已访问过的资源，**先查流量、不要重复 curl 同一 URL**。traffic_search **必须指定 host**、默认只回 3 条极轻量索引(id/method/url/status/resp_len，无响应内容)，需要更多显式调大 limit；可用 body_contains 在请求/响应正文里做全文搜索(至少 3 字符，支持子串和中文，如找密码/密钥/报错/内网地址)；要看某条原文用 traffic_get(id)，其中超大正文显示为 @blob sha256:<hash>，用 traffic_blob(hash) 分段取全文。"
}

// artifactSpec is 段 [C]: the code-owned, non-editable tail appended to every
// pentest agent's prompt — intermediate artifacts must land in the shared work
// dir, never /tmp. Guaranteed present regardless of how the DB body is edited.
func artifactSpec(dir string) string {
	return "\n\n**中间产物输出规约**：脚本、payload、抓到的响应体、临时数据等一切中间产物，**一律写到本任务工作目录 " + dir + "**（相对路径即写在这里，也可用该绝对路径）——**不要写 /tmp、不要用其它绝对路径**。"
}

// workerArtifactSpec is the worker's 段 [C]: its per-intent run dir is pre-created
// by the engine (ensureRunDir), so it just writes relative paths there — no manual
// mkdir, no cross-worker name collisions.
func workerArtifactSpec(runDir string) string {
	return "\n\n**中间产物输出规约**：脚本、payload、抓到的响应体、临时数据等一切中间产物，**一律写到本次意图的专属工作目录 " + runDir + "**（已自动建好，直接用相对路径写在这里即可，无需再手动建目录）——**不要写 /tmp、不要用其它绝对路径**。"
}

// ensureRunDir builds and creates an agent's working directory under base:
// <base>/tasks/<taskID> for planner/main; <base>/tasks/<taskID>/i<intentID> for a
// worker (intentID<=0 → task dir only). The "tasks/" segment groups per-task dirs
// symmetrically with the chat agent's "sessions/<sessionID>". Best-effort mkdir — on
// failure, writes fail the same way an unwritable CWD would.
func ensureRunDir(base string, taskID, intentID int64) string {
	dir := filepath.Join(base, "tasks", strconv.FormatInt(taskID, 10))
	if intentID > 0 {
		dir = filepath.Join(dir, "i"+strconv.FormatInt(intentID, 10))
	}
	_ = os.MkdirAll(dir, 0o755)
	return dir
}

// cmdOutDir is the SDK large-tool-output spill dir under an agent's run dir.
func cmdOutDir(dir string) string { return filepath.Join(dir, "cmd-output") }

func workerSystem(proxyAddr, caCert, dataDir, runDir string) string {
	return workerSystemFor("worker", proxyAddr, caCert, dataDir, runDir)
}

// workerSystemFor is workerSystem with an explicit agent key so code-audit (and
// any custom) workers render their own prompt overrides while keeping the
// code-owned pentest tail. Audit mode does NOT use this function: it must not
// inherit the traffic/artifact (Bash-oriented) blocks.
func workerSystemFor(agentKey, proxyAddr, caCert, dataDir, runDir string) string {
	body := renderSystem(agentKey, workerDefaultTmpl, WorkerVars{ProxyAddr: proxyAddr, DataDir: dataDir, Now: nowStr()})
	// caCert is present only when the recording MITM is on, which is exactly when
	// the traffic_* tools are registered — so it gates the traffic-tool note.
	// Optional finding guidance is added for every role after tool resolution.
	return body + workerTrafficBlock(caCert != "") + workerArtifactSpec(runDir)
}

// renderIntentTask formats the claimed intent for the worker's launch USER message:
// the intent is the worker's whole job. It used to live in the system prompt; it now
// rides in the first user turn (together with the situational overview) so the system
// prompt stays static/role-only — same move as the planner's situational block.
// intentAssetIDs pulls the intent's target asset ids out of its payload
// (planner's add_intent stores them as a numeric asset_ids array). nil on absence
// or malformed payload.
func intentAssetIDs(intent *db.Node) []int64 {
	if intent == nil {
		return nil
	}
	var p struct {
		AssetIDs []int64 `json:"asset_ids"`
	}
	if err := json.Unmarshal(intent.Payload, &p); err != nil {
		return nil
	}
	return p.AssetIDs
}

func renderIntentTask(intent *db.Node) string {
	return fmt.Sprintf("\n\n【你领到的意图（本次唯一任务：只做这一条、只产生事实、做完即停）】：\n%s\n意图 id: %d（写回 record_fact / report_finding 时传它）", string(intent.Payload), intent.ID)
}

// renderAuditIntentTask is the code-audit variant: write-back tools are the
// audit ones, and completing the intent requires a coverage receipt.
func renderAuditIntentTask(intent *db.Node) string {
	rendered := fmt.Sprintf("\n\n【你领到的审计意图（本次唯一任务：完成它并提交覆盖回执）】：\n%s\n意图 id: %d（report_code_finding / audit_intent_complete 时传它）\n%s", string(intent.Payload), intent.ID, auditWorkerMethodologyPrompt())
	if site := auditIntentDeepDiveSite(intent.Payload); site != nil {
		rendered += auditSiteDeepDiveProtocolPrompt(site)
	}
	return rendered
}

// auditIntentDeepDiveSite returns the anchored sink site when the intent payload
// is a site deep-dive intent (audit.deep_dive with audit.site), else nil.
func auditIntentDeepDiveSite(payload json.RawMessage) *audit.SinkSite {
	if len(payload) == 0 {
		return nil
	}
	var p struct {
		Audit struct {
			DeepDive bool `json:"deep_dive"`
			Site     *struct {
				Language string `json:"language"`
				CWE      string `json:"cwe"`
				Path     string `json:"path"`
				Line     int    `json:"line"`
				Symbol   string `json:"symbol"`
				Receiver string `json:"receiver"`
				SinkKey  string `json:"sink_key"`
			} `json:"site"`
		} `json:"audit"`
	}
	if err := json.Unmarshal(payload, &p); err != nil || !p.Audit.DeepDive || p.Audit.Site == nil {
		return nil
	}
	return &audit.SinkSite{
		Language: p.Audit.Site.Language,
		CWE:      p.Audit.Site.CWE,
		Path:     p.Audit.Site.Path,
		Line:     p.Audit.Site.Line,
		Symbol:   p.Audit.Site.Symbol,
		Receiver: p.Audit.Site.Receiver,
		SinkKey:  p.Audit.Site.SinkKey,
	}
}

// auditSiteDeepDiveProtocolPrompt is the four-step single-site deep-dive
// protocol (Omni-Audit site deep dive) appended to site deep-dive intents.
func auditSiteDeepDiveProtocolPrompt(site *audit.SinkSite) string {
	return fmt.Sprintf("\n\n【站点级深挖协议（S4D：单点深挖，不是批量普查）】\n本次意图只处理一个候选站点：\n- 站点：%s %s @%s:%d（%s%s）\n- sink_key：%s\n按以下四步完成单点深挖：\n① RESOURCE-NAME TRACE：资源名/类名从哪来？逐层追溯常量、配置、注解、数据库、调用方传参，每一层给出 file:line 证据。\n② INTENT vs CAPABILITY：站点所在代码的设计意图（加载插件/读配置/类加载）与实际能力边界（可加载任意类？可读任意路径？可访问任意 URL？）对比，引用语言模式/框架知识佐证。\n③ CHAIN CONSTRUCTION：构造可达链：谁（入口/可控输入）→ 经过哪些转换 → 到达该站点，列出每一跳证据。\n④ VERDICT：只输出一个结论：\n   - 确认漏洞：调用 report_code_finding，code_evidence.location.path 必须等于 %s、location.line 必须等于 %d（漂移会被拒收）；sink 指向该站点，trace 给出链证据。\n   - 无漏洞：调用 audit_intent_complete 提交 sink_keys=[\"%s\"]、status=benign（或 missed，附原因）。\n   - 只能到可疑：status=candidate，说明还缺什么证据。\n锚定要求：本意图的 finding 必须落在该站点行；其它文件/其它行的发现不能充当本意图结论。",
		site.Language, site.CWE, site.Path, site.Line, site.Symbol, receiverSuffix(site.Receiver),
		site.SinkKey, site.Path, site.Line, site.SinkKey)
}

func receiverSuffix(receiver string) string {
	if strings.TrimSpace(receiver) == "" {
		return ""
	}
	return "，receiver=" + receiver
}

func auditWorkerMethodologyPrompt() string {
	return "\n\n【审计方法论】：\n" +
		"- 先定位入口点和攻击者可控输入，再追踪状态机与错误契约。\n" +
		"- 区分永久错误和临时可恢复状态，检查调用方契约是否把两者混用。\n" +
		"- 执行宏展开，追踪所有调用方、重试循环和固定大小缓冲的交互。\n" +
		"- 每个结论必须先形成证明链，再做反证；只有反证失败才报告为候选漏洞。\n"
}

// renderWorkerGraphOverview folds the global situational snapshot into the worker's
// launch USER message for AWARENESS ONLY. The framing is deliberately strong: the overview
// must NOT widen the worker's job — it still does only its assigned intent. Its sole
// purpose is letting the worker read context (existing facts/assets/hints)
// so it avoids redundant work and doesn't re-derive what others already found.
func renderWorkerGraphOverview(data map[string]any) string {
	// coverage 是给规划者判断「哪类测得少 / 要不要扩范围」的信号，与 worker「只做领到的
	// 那条意图、别追未覆盖的点」的职责边界相悖 → 从 worker 视图里剔除。data 是本次 worker
	// 专属的新 map，删键不影响 planner。
	delete(data, "coverage")
	b, err := json.Marshal(data)
	if err != nil {
		return "" // fall back silently: the worker just won't have the global context
	}
	return "\n\n【全局探索态势（只读，帮你把自己这条意图放进大局看）】：\n" +
		"下面是整个任务当前的探索概况。用途有两个：一是知道别人已发现什么，别重复；二是让你探自己这条意图时，能联想到它和全局的关系。\n" +
		"**发散是好事**：探本意图时尽管深想、多联想。唯一的界线是——别真的动手去执行别的意图（那是别的 worker 的事，由规划者调度）。但凡你联想到有价值的线索（跨资产的联动、疑似另一条利用链的入口、全局层面的可疑点），**务必写进 fact 交规划者**——这是你重要的产出，不是可有可无。宁可多报一条让规划者判断，也别自己咽下去。\n" +
		string(b)
}

// Execute runs one intent. hooks (the per-task Guard) gates every tool call; may
// be nil. emit, if non-nil, receives one ActivityRecord per execution step.
// notifyFinding, if non-nil, is called (intentID, summary) when this worker writes
// a finding (report_finding) so the task's planner wakes mid-flight — with context
// on which intent found what — instead of waiting for the worker to finish.
// Returns the terminal reason (so the engine can distinguish completed vs
// max_turns) and a per-kind breakdown of what was written back (so an intent that
// explored but persisted nothing isn't mistaken for done, and the engine can log
// facts/assets/findings separately instead of lumping them under "facts").
func (w *Worker) Execute(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string)) (harness.TerminalReason, WriteCounts, error) {
	return w.execute(ctx, name, taskID, as, ts, intent, hooks, emit, enr, notifyFinding, "", "")
}

// ExecuteWithMessage runs the next turn in the same intent conversation with a
// human-authored message. The HTTP handler does not edit the transcript;
// agentcore records the message as a normal user turn when this Worker starts.
// This keeps Worker continuation identical to the regular agent chat flow.
func (w *Worker) ExecuteWithMessage(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string), requestID, message string) (harness.TerminalReason, WriteCounts, error) {
	return w.execute(ctx, name, taskID, as, ts, intent, hooks, emit, enr, notifyFinding, strings.TrimSpace(requestID), strings.TrimSpace(message))
}

func (w *Worker) execute(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string), requestID, message string) (harness.TerminalReason, WriteCounts, error) {
	if w.externalRuntime != nil {
		return w.executeExternal(ctx, name, taskID, ts, intent, emit, notifyFinding, requestID, message)
	}
	tsx := NewToolSet(ts, name)
	tsx.SetFindingRecorder(w.findingRecorder)
	tsx.SetTaskID(taskID)
	coverageEnabled := as == nil || as.CoverageEnabled(taskID)
	tsx.SetCoverageEnabled(coverageEnabled)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetOwnerNode(intent.ID)         // assets this worker discovers anchor to its intent → visible to the task
	tsx.SetEnrich(enr)                  // async DNS/HTTP auto-completion for assets this worker writes
	tsx.SetNotifyFinding(notifyFinding) // report_finding 落库时当场唤醒 planner，带上「哪个意图+finding」
	tsx.SetNotify(w.notify)             // audit verification/hypothesis/coverage writes wake the planner
	tsx.SetAuditMode(w.auditMode)
	tsx.SetAuditDeps(w.auditDeps)
	tsx.SetAuditCodeGraph(w.auditCodeGraph)
	tsx.SetAuditSourceRoot(w.auditSourceRoot)
	tsx.SetAuditFallback(w.auditFallback)
	tsx.SetAuditIntentAnchor(auditIntentDeepDiveSite(intent.Payload))
	// A task-scoped CodeGraph client is reused across intents; reset its loop
	// budget before this intent's first query.
	w.resetAuditLoopBudget()
	agentKey := w.resolvedAgentKey()
	// base = built-in worker tools ∪ host tools (traffic) ∪ default tools (incl. Bash);
	// then augment with the agent's visible skills/MCP. During the SDK settlement
	// phase, Bash is hidden via Settlement.DisabledTools (no local gating needed).
	// Audit mode replaces the whole base with the curated audit surface.
	base := w.workerBaseTools(tsx)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts), IntentID: intent.ID})
	// Audit mode bypasses AugmentTools entirely (see assembleAgentTools): MCP,
	// skills, interactive_shell, host tools and DB bindings cannot add tools.
	tools, def, cleanup := assembleAgentTools(ctx, w.auditMode, agentKey, base)
	defer cleanup()

	// 意图是 worker 的【唯一职责、贯穿整个 run 的不变量】→ 连同启动指令、意图锚定的目标资产
	// 原始数据一起放进 system prompt：system 每次 run 都重新拼一遍、绝不会被 compaction 压掉，
	// 长 run 里意图永远在场，续跑时也不依赖 transcript 历史是否留住那条首消息。代价是 system
	// 混入 per-intent 易变数据、失去跨意图缓存复用；这是刻意的取舍（意图丢失比省 token 严重得多）。
	// 与 planner「态势块放 user turn」分叉是有意的：planner 本身是产意图的那个、没有单一 mandate，
	// worker 有。仅【全局态势 overview】留在启动 user 消息里——它可降级、容忍 stale，压掉无碍。
	// 本次意图的专属工作目录 <workDir>/tasks/<taskID>/i<intentID>，引擎侧先建好。
	runDir := ensureRunDir(w.workDir, taskID, intent.ID)
	// The run-wide intent is not the current tool action. Do not forward it or
	// inherit a parent run's background into the action reviewer.
	ctx = intercept.WithReviewContext(ctx, runDir, intercept.ReviewBackground{})
	overview := renderWorkerGraphOverview(tsx.graphOverviewData())
	sysBody := ""
	if w.auditMode {
		// Code-owned audit discipline; no pentest traffic/artifact blocks (audit
		// workers have neither shell nor traffic tools).
		sysBody = auditWorkerSystem(agentKey, w.workDir)
	} else {
		sysBody = workerSystemFor(agentKey, w.proxyAddr, w.proxyCACert, w.workDir, runDir)
	}
	if w.wantConstraints() {
		sysBody += constraintBlock(ts) // 操作约束(若有)注入系统提示,worker 执行时严格遵守
	}
	// 意图块 → 意图锚定资产块 → 启动指令，依次追加到 system 尾部（与 constraintBlock 同一套追加法）。
	if w.auditMode {
		sysBody += renderAuditIntentTask(intent)
	} else {
		sysBody += renderIntentTask(intent)
	}
	if as != nil {
		if ids := intentAssetIDs(intent); len(ids) > 0 {
			if assets, err := as.GetByIDs(ids); err == nil && len(assets) > 0 {
				if b, err := json.Marshal(assets); err == nil {
					sysBody += "\n\n本意图 asset_ids 对应的目标资产：\n" + string(b)
				}
				// 意图明确针对的这些资产 → 自动纳入任务测试范围（与 insertAssets 同一套
				// 保守粒度）。upsertTaskScope 的 ON CONFLICT DO NOTHING + uq_task_scope
				// 唯一索引保证不会重复添加；重跑/重试同样是幂等 no-op。
				// 资产覆盖度功能关闭时不再累积测试范围(分母)。
				if coverageEnabled {
					for _, a := range assets {
						_ = as.AddAutoScope(taskID, a.Type, a.Domain, a.URL, a.IP)
					}
				}
			}
		}
	}
	if w.auditMode {
		sysBody += "\n\n开始执行上面这条意图：只用审计工具分析并写回证据；完成覆盖回执（audit_intent_complete）后停止。"
	} else {
		sysBody += "\n\n开始执行上面这条意图：只做它、只产生事实、assets、finding、做完即停。"
	}
	system, boundary := deferredSystem(sysBody, def)
	// 任务级 deadline(经 ctx 注入)夹逼本 run 的墙钟预算 + 决定收尾词(见 taskclock.go)。
	tc := taskClockFrom(ctx)
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, w.runTimeout)
	// Settlement prompts are resolved by agent key too. Audit runs must not fall
	// back to the pentest worker wrap-up (which points at insert_assets /
	// report_finding / Bash); with the audit key they use the generic "write back
	// what you have" prompt until a code_worker-specific override is configured.
	settleKey := "worker"
	if w.auditMode {
		settleKey = agentKey
	}
	settle := wrapupSettlement(settleKey, []string{"Bash"})
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask(settleKey, []string{"Bash"}, clamped)
	}
	// Audit runs are offline by construction: WebFetch/WebSearch/Bash are off in
	// addition to being absent from the curated tool list. The tool list is the
	// security boundary, which is why ModeBypass is safe here: nothing reachable
	// can execute target code, reach the network, or mutate the source tree.
	enableWebFetch := true
	enableWebSearch := w.webSearch.Enabled
	bashEnv := proxyEnv(w.proxyAddr, w.proxyCACert)
	if w.auditMode {
		enableWebFetch, enableWebSearch, bashEnv = false, false, nil
	}
	opts := agentcore.Options{
		Provider:        w.prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           tools,
		DeferredTools:   def.Deferred,
		UnlockSet:       def.Unlock,
		PermissionMode:  permission.ModeBypass,
		// WebFetch 走记录代理，其 HTTP 与 curl 一样被留痕；载入代理 CA 让经 MITM
		// 重签的 HTTPS 证书能【正常校验通过】（而非关掉校验）。proxy 空则直连。
		EnableWebFetch: enableWebFetch,
		WebFetchProxy:  w.proxyAddr,
		WebFetchCACert: w.proxyCACert,
		// 联网搜索(可选)。ddgs 无需 key；brave-free 需 BraveKey；tavily 需 TavilyKey。
		// WebSearchProxy 是独立的出口代理(http/https/socks5)，与记录流量的 MITM 代理无关；空则直连。
		EnableWebSearch:       enableWebSearch,
		WebSearchBackend:      w.webSearch.Backend,
		BraveSearchAPIKey:     w.webSearch.BraveKey,
		TavilySearchAPIKey:    w.webSearch.TavilyKey,
		DeepSeekSearchBaseURL: w.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  w.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:   w.webSearch.DeepSeekModel,
		WebSearchProxy:        w.webSearch.Proxy,
		// Bash 子命令的 HTTP 默认走记录代理 + 信任其 CA（工具无需 -x/-k）。
		BashEnv:    bashEnv,
		WorkingDir: runDir,
		MaxTurns:   w.maxTurns, // 0 = unlimited (configurable in agent management)
		// 墙钟预算,轮边界判,不打断半路;0 = 不限。有任务级 deadline 时夹逼到 min(自身预算,
		// 距 deadline 剩余),让本 run 在任务到点时自然进收尾(见 taskclock.go)。
		MaxDuration: maxDur,
		// 命中预算(轮次 OR 时长)→ SDK 跑一轮收尾(隐藏 Bash),把已识别的写回,避免烂尾。
		// clamped(被任务 deadline 夹逼)时用 PromptByReason:因超时=任务到点→任务超时词,
		// 因步数=夹逼窗口内步数先耗尽→回落 per-run 词。非 clamped 维持纯 per-run。
		Settlement: settle,
		// large tool output spills to cmd-output/ with a head + pointer (SDK tool.Capture);
		// full output preserved on disk. 截断上限用 SDK 默认(30000 字符)。
		ToolOutputDir: cmdOutDir(runDir),
		Compaction:    compactionConfig(w.compactionWindow()), // long tool-heavy runs stay within the window
		Todos:         actool.NewTodoStore(),                  // 会话级临时待办（TodoWrite），纯规划用，退出即丢
		NonStreaming:  w.nonStreaming(),                       // 该 profile 选非流式时走 Provider.Complete
		MaxTokens:     w.maxTokens(),                          // 0 = 不发上限,由服务端默认值决定
	}
	if w.auditMode {
		// The SDK otherwise auto-injects TaskOutput/TaskStop/TaskList/Monitor;
		// Monitor can spawn an arbitrary shell command. DisallowedTools is the
		// permission-layer backup in addition to the curated Tools list.
		opts.DisableBackgroundTasks, opts.DisallowedTools = auditSessionSafetyOptions()
	}
	if hooks != nil { // typed-nil guard: only set when concrete (avoids harness panic)
		opts.Hooks = hooks
	}
	if w.tx != nil { // persist raw LLM conversation; one file per worked intent
		opts.Transcript = w.tx
		opts.SessionID = WorkerSessionID(ts.ID(), intent.ID)
	}
	intentID := intent.ID
	emitWrap := func(r db.Activity) {
		if emit != nil {
			r.NodeID, r.Worker = &intentID, name
			emit(r)
		}
	}
	// 意图 / 启动指令 / 意图锚定资产已随 system prompt 下发（见上方 sysBody 组装）。
	// 这条启动 user 消息只承载【全局态势 overview】——可降级的了解大局信息，压掉无碍。
	// overview 罕见地 marshal 失败为空时，回退一句启动词，避免首轮出现空 user 消息。
	input := overview
	if strings.TrimSpace(input) == "" {
		if w.auditMode {
			input = "开始执行 system 里领到的审计意图：只用审计工具分析并提交覆盖回执，完成后停止。"
		} else {
			input = "开始执行 system 里领到的意图：只做它、只产生事实、assets、finding、做完即停。"
		}
	}

	// 实验功能:开启后由 noa 接管上下文压缩(归档集中在 <workDir>/noa/<SessionID> 下,持久)。
	noaSession := WorkerSessionID(ts.ID(), intent.ID)
	enableNoa(&opts, w.noaEnabledFn, w.workDir, noaSession, noaWarn(noaSession))
	ctx = attachSideCapture(ctx, &opts)
	s := agentcore.NewSession(opts)
	defer s.Close() // release the session's background-task manager (temp dir + processes)

	// Resume prior conversation if this intent was paused/blocked/exhausted and is
	// being re-run. The transcript ID is deterministic per intent, so if a prior
	// session exists the worker continues from where it left off instead of
	// restarting from scratch.
	alreadyRecorded := false
	if w.tx != nil {
		_ = s.Resume(opts.SessionID)
		alreadyRecorded = requestID != "" && hasWorkerChatMessage(s.Messages(), requestID)
		if len(s.Messages()) > 0 && message == "" {
			seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
			input = "继续执行。"
		} else if len(s.Messages()) > 0 {
			seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
		}
	}
	if message != "" {
		if alreadyRecorded {
			input = "继续执行上一次人工对话输入的新意图。不要重复已经完成的动作。"
		} else if len(s.Messages()) > 0 {
			input = workerChatMarker(requestID) + "\n【人工对话输入的新意图】\n" + message +
				"\n\n请立即按这条人工输入执行，完成后再根据上下文决定原任务是否需要继续。"
		} else {
			input += "\n\n" + workerChatMarker(requestID) + "\n【人工对话输入的新意图】\n" + message +
				"\n\n请优先执行这条人工输入。"
		}
	}

	// Budgets + settlement are owned by the SDK (MaxTurns/MaxDuration + Settlement):
	// on hit it runs a wrap-up turn and finishes with ReasonMaxTurns/ReasonTimeout.
	// MaxDuration now interrupts an in-flight tool at the wall-clock deadline and
	// enters the wrap-up phase on the live ctx, so a run whose tool overran the budget
	// still settles (no external hard-timeout backstop needed). ctx itself carries only
	// pause / planner kill / shutdown, which the engine distinguishes and re-queues/stops.
	_, reason, err := captureRunSession(ctx, s, input, emitWrap)
	return reason, tsx.Writes(), err
}

func (w *Worker) executeExternal(ctx context.Context, name string, taskID int64, ts *db.ExplorationStore, intent *db.Node, emit func(db.Activity), notifyFinding func(int64, string), requestID, message string) (harness.TerminalReason, WriteCounts, error) {
	prompt := string(intent.Payload)
	if strings.TrimSpace(message) != "" {
		prompt += "\n\n" + message
	}
	outputDir := filepath.Join(w.workDir, "audit", "workers", fmt.Sprintf("intent-%d", intent.ID))
	workspace := w.auditSourceRoot
	if workspace == "" {
		workspace = w.workDir
	}
	if !w.auditMode {
		// Pentest workers run inside the intent's own artifact directory and
		// carry the pentest role prompt plus the JSON write-back contract, so
		// CLIs without schema enforcement (e.g. opencode run) still return
		// parseable results.
		workspace = ensureRunDir(w.workDir, taskID, intent.ID)
		outputDir = filepath.Join(workspace, "worker-cli")
		prompt = pentestExternalPrompt(intent, message)
	}
	req := WorkerRequest{
		TaskID:       taskID,
		IntentID:     intent.ID,
		Name:         name,
		Prompt:       prompt,
		Workspace:    workspace,
		SnapshotRoot: workspace,
		OutputDir:    outputDir,
		Privileged:   w.externalRuntimePrivileged,
		Audit:        w.auditMode,
	}
	result, runErr := w.externalRuntime.Run(ctx, req)
	var writes WriteCounts
	var recordErr error
	if w.auditMode {
		writes, recordErr = w.recordExternalFindings(ctx, name, taskID, ts, intent, result, notifyFinding)
	} else {
		writes, recordErr = w.recordExternalPentestResult(ctx, name, taskID, ts, intent, &result, notifyFinding)
	}
	if emit != nil {
		intentID := intent.ID
		detail := result.RawOutput
		if len(result.Warnings) > 0 {
			detail = strings.TrimSpace(detail + "\n\n【警告】\n" + strings.Join(result.Warnings, "\n"))
		}
		emit(db.Activity{
			Worker:  name,
			Kind:    "text",
			Summary: firstNonEmptyAgent(result.Summary, "外部 worker 完成"),
			Detail:  detail,
			NodeID:  &intentID,
		})
	}
	if recordErr != nil {
		return harness.ReasonModelError, writes, recordErr
	}
	if runErr != nil {
		if result.Status == externalWorkerStatusTimeout || errors.Is(runErr, context.DeadlineExceeded) {
			return harness.ReasonTimeout, writes, runErr
		}
		return harness.ReasonModelError, writes, runErr
	}
	if result.Status == externalWorkerStatusFailed {
		return harness.ReasonModelError, writes, fmt.Errorf("外部 worker %s 返回失败状态", w.externalRuntime.Name())
	}
	return harness.ReasonCompleted, writes, nil
}

// pentestExternalPrompt renders the one-intent job for an external CLI agent.
// It condenses the builtin worker contract (single intent, authorized scope,
// evidence-based findings, stop when done) and pins the JSON result shape.
func pentestExternalPrompt(intent *db.Node, message string) string {
	var b strings.Builder
	b.WriteString("你是授权渗透测试平台的执行 worker，刚领取了一条意图。你的唯一职责：完成这一条意图、给出结论、然后停止。\n")
	b.WriteString("规则：\n")
	b.WriteString("1. 只做这条意图内的探测；只在授权范围内操作，探测前自检是否越权或破坏。\n")
	b.WriteString("2. 所有结论必须来自你真实执行的命令/请求输出；没有复现证据的线索写进 summary，不要报成 finding。\n")
	b.WriteString("3. findings 只收录本次真实触发、且带可复现证据（请求/响应或命令输出）的漏洞。\n")
	b.WriteString("4. 脚本、payload、抓包等中间产物一律写在当前工作目录（workspace）下，不要写 /tmp 或其它绝对路径。\n\n")
	fmt.Fprintf(&b, "【你领到的意图（本次唯一任务）】：\n%s\n意图 id: %d\n\n", string(intent.Payload), intent.ID)
	if trimmed := strings.TrimSpace(message); trimmed != "" {
		fmt.Fprintf(&b, "【人工补充指令】：\n%s\n\n", trimmed)
	}
	b.WriteString(`完成后只输出一个 JSON 对象（不要包裹 Markdown、不要输出其它文字）：`)
	b.WriteString(`{"status":"done|failed|timeout","summary":"一句话总结本次探测结论（必填）",`)
	b.WriteString(`"findings":[{"title":"漏洞标题","vuln_class":"漏洞类别，如 SQL Injection","cwe_id":"CWE-89",`)
	b.WriteString(`"severity":"critical|high|medium|low","summary":"发现摘要",`)
	b.WriteString(`"evidence":"可复现证据：命令 + 最关键的一两行输出","confidence":0.75}],`)
	b.WriteString(`"notes":["补充说明或移交规划者的线索"]}`)
	return b.String()
}

// recordExternalPentestResult writes an external pentest worker's outcome back
// into the exploration graph: the summary becomes a fact anchored to the intent
// (so the planner learns what happened), and findings go through the regular
// pentest finding store with PoC-shaped evidence.
func (w *Worker) recordExternalPentestResult(ctx context.Context, name string, taskID int64, ts *db.ExplorationStore, intent *db.Node, result *WorkerResult, notifyFinding func(int64, string)) (WriteCounts, error) {
	var writes WriteCounts
	if result.Status == externalWorkerStatusFailed {
		// Failed CLI runs are re-queued; recording the error text as a fact
		// would inflate the graph on every retry.
		return writes, nil
	}
	if ts == nil {
		if len(result.Findings) > 0 || strings.TrimSpace(result.Summary) != "" || strings.TrimSpace(result.RawOutput) != "" {
			return writes, errors.New("外部 worker 结果无法入库：探索存储不可用")
		}
		return writes, nil
	}
	summary := strings.TrimSpace(result.Summary)
	if summary == "" {
		summary = externalSummaryFallback(result.RawOutput)
	}
	if summary != "" {
		payload := map[string]any{"summary": summary, "confidence": "observed"}
		if detail := strings.TrimSpace(result.RawOutput); detail != "" && detail != summary {
			payload["detail"] = detail
		}
		if len(result.Warnings) > 0 {
			payload["warnings"] = result.Warnings
		}
		factID, err := ts.AddNode(db.KindFact, payload, 5, "confirmed", name, nil)
		if err != nil {
			return writes, err
		}
		if err := ts.Link(intent.ID, db.RelYields, factID); err != nil {
			return writes, err
		}
		writes.Facts++
	}
	for _, finding := range result.Findings {
		title := strings.TrimSpace(finding.Title)
		severity := strings.ToLower(strings.TrimSpace(finding.Severity))
		if title == "" || !validPentestSeverity(severity) {
			result.Warnings = append(result.Warnings, fmt.Sprintf("跳过无效外部 finding: %s", title))
			continue
		}
		vulnClass := strings.TrimSpace(finding.VulnClass)
		if vulnClass == "" {
			vulnClass = strings.TrimSpace(finding.CWEID)
		}
		if vulnClass == "" {
			vulnClass = "Uncategorized"
		}
		findingSummary := firstNonEmptyAgent(finding.Summary, title)
		input := db.RecordFindingInput{
			TaskID:        taskID,
			ExplorationID: ts.ID(),
			IntentID:      intent.ID,
			VulnClass:     vulnClass,
			Name:          title,
			Severity:      severity,
			Summary:       findingSummary,
			Evidence:      firstNonEmptyAgent(finding.Evidence, title),
			Worker:        name,
		}
		var recorded *db.RecordedFinding
		var err error
		if w.findingRecorder != nil {
			recorded, err = w.findingRecorder.Record(ctx, input, nil)
		} else {
			recorded, err = ts.RecordFinding(ctx, input)
		}
		if err != nil {
			return writes, err
		}
		if recorded != nil && !recorded.Duplicate {
			writes.Findings++
			if notifyFinding != nil {
				notifyFinding(intent.ID, findingSummary)
			} else if w.notify != nil {
				w.notify()
			}
		}
	}
	return writes, nil
}

func validPentestSeverity(severity string) bool {
	switch severity {
	case "critical", "high", "medium", "low":
		return true
	}
	return false
}

func externalSummaryFallback(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if runes := []rune(trimmed); len(runes) > 500 {
			return string(runes[:500]) + "…"
		}
		return trimmed
	}
	return ""
}

func (w *Worker) recordExternalFindings(ctx context.Context, name string, taskID int64, ts *db.ExplorationStore, intent *db.Node, result WorkerResult, notifyFinding func(int64, string)) (WriteCounts, error) {
	var writes WriteCounts
	if w.auditDeps == nil {
		if len(result.Findings) > 0 {
			return writes, errors.New("外部 worker 结果无法入库：审计持久化服务未接入")
		}
		return writes, nil
	}
	for _, finding := range result.Findings {
		cwe := strings.ToUpper(strings.TrimSpace(finding.CWEID))
		severity := strings.ToLower(strings.TrimSpace(finding.Severity))
		title := strings.TrimSpace(finding.Title)
		symbol := strings.TrimSpace(finding.Symbol)
		if symbol == "" {
			symbol = title
		}
		confidence := finding.Confidence
		if confidence <= 0 {
			confidence = 0.5
		}
		if cwe == "" || title == "" || !audit.ValidSeverity(severity) || finding.Line <= 0 || finding.File == "" || symbol == "" {
			result.Warnings = append(result.Warnings, fmt.Sprintf("跳过无效外部 finding: %s", title))
			continue
		}
		normalizedPath := audit.NormalizeCodePath(finding.File)
		if site := auditIntentDeepDiveSite(intent.Payload); site != nil {
			wantPath := audit.NormalizeCodePath(site.Path)
			if normalizedPath != wantPath || finding.Line != site.Line {
				result.Warnings = append(result.Warnings, fmt.Sprintf("跳过未锚定站点深挖的外部 finding %q：必须锚定 %s:%d（实际 %s:%d）", title, wantPath, site.Line, normalizedPath, finding.Line))
				continue
			}
		}
		evidence := audit.CodeEvidence{
			Version:    audit.CodeEvidenceVersion,
			CWEID:      cwe,
			Title:      title,
			Severity:   severity,
			Confidence: confidence,
			Verification: audit.Verification{
				Status: audit.VerificationCandidate,
			},
			Location: audit.CodeLocation{
				Path:   normalizedPath,
				Line:   finding.Line,
				Symbol: symbol,
			},
			Analysis: audit.Analysis{
				IntentID: intent.ID,
				Backend:  w.externalRuntime.Name(),
			},
		}
		if err := audit.ValidateCodeEvidenceFor(evidence, audit.VerificationCandidate); err != nil {
			result.Warnings = append(result.Warnings, fmt.Sprintf("跳过证据不完整的外部 finding %s: %v", title, err))
			continue
		}
		raw, err := audit.MarshalCodeEvidence(evidence)
		if err != nil {
			return writes, err
		}
		input := db.RecordFindingInput{
			TaskID:        taskID,
			ExplorationID: explorationID(ts),
			IntentID:      intent.ID,
			VulnClass:     cwe,
			Name:          title,
			Severity:      severity,
			Summary:       firstNonEmptyAgent(finding.Summary, title),
			Evidence:      firstNonEmptyAgent(finding.Evidence, title),
			Worker:        name,
			CWEID:         cwe,
			CodePath:      normalizedPath,
			CodeLine:      finding.Line,
			CodeSymbol:    symbol,
			Confidence:    confidence,
			Verification:  audit.VerificationCandidate,
			DedupeKey:     audit.DedupeKey(cwe, normalizedPath, finding.Line, symbol),
			CodeEvidence:  raw,
		}
		recorded, err := w.auditDeps.ReportCodeFinding(ctx, input)
		if err != nil {
			return writes, err
		}
		if recorded != nil && !recorded.Duplicate {
			writes.Findings++
			if notifyFinding != nil {
				notifyFinding(intent.ID, input.Summary)
			} else if w.notify != nil {
				w.notify()
			}
		}
	}
	return writes, nil
}
