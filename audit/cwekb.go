package audit

import "strings"

// CWEKnowledge is the deterministic CWE knowledge entry used to enrich reports
// with Chinese type names, impact and fix guidance plus a severity-based CVSS
// 3.1 vector. The tables are ported verbatim from the Omni-Audit engine
// (packages/engine/src/utils/audit-report.ts, CWE_CN / CWE_IMPACT / CWE_FIX /
// SEV_CVSS) so both tools render the same classification. They are data, not
// instructions: the worker's own evidence always takes precedence.
type CWEKnowledge struct {
	NameCN   string `json:"name_cn,omitempty"`
	ImpactCN string `json:"impact_cn,omitempty"`
	FixCN    string `json:"fix_cn,omitempty"`
}

var cweKnowledgeCN = map[string]CWEKnowledge{
	"CWE-78":   {NameCN: "命令注入", ImpactCN: "远程命令执行(RCE)", FixCN: "避免拼接命令字符串,使用参数化进程 API 与白名单校验"},
	"CWE-94":   {NameCN: "代码注入", ImpactCN: "任意代码执行", FixCN: "禁止动态求值,改用白名单与静态替代方案"},
	"CWE-22":   {NameCN: "路径穿越", ImpactCN: "任意文件读取/写入", FixCN: "路径规范化 + 根目录包含校验(canonicalization 后比对)"},
	"CWE-918":  {NameCN: "服务端请求伪造(SSRF)", ImpactCN: "内网探测与攻击(SSRF)", FixCN: "URL 白名单/内网 IP 过滤 + 禁止用户直控目标地址"},
	"CWE-502":  {NameCN: "不安全反序列化", ImpactCN: "远程代码执行(RCE)", FixCN: "反序列化前类型白名单校验,避免不可信数据反序列化"},
	"CWE-79":   {NameCN: "跨站脚本(XSS)", ImpactCN: "会话劫持/钓鱼/敏感信息窃取", FixCN: "输出编码 + CSP + 安全渲染(避免 innerHTML/模板注入)"},
	"CWE-89":   {NameCN: "SQL 注入", ImpactCN: "数据库数据泄露与篡改", FixCN: "参数化查询/ORM 安全 API,禁止字符串拼接 SQL"},
	"CWE-611":  {NameCN: "XML 外部实体注入(XXE)", ImpactCN: "敏感文件读取与内网探测", FixCN: "禁用外部实体解析(XXE 防护配置)"},
	"CWE-327":  {NameCN: "弱加密算法", ImpactCN: "加密数据被破解", FixCN: "升级为强加密算法(AES-GCM/SHA-256 以上)"},
	"CWE-287":  {NameCN: "认证绕过", ImpactCN: "未授权访问", FixCN: "统一认证入口,收紧过滤器豁免面并补授权校验"},
	"CWE-798":  {NameCN: "硬编码凭据", ImpactCN: "凭据泄露导致账户接管", FixCN: "移除硬编码凭据,改用密钥管理服务"},
	"CWE-434":  {NameCN: "任意文件上传", ImpactCN: "恶意文件上传导致 RCE", FixCN: "文件类型白名单 + 内容检测 + 存储隔离"},
	"CWE-347":  {NameCN: "JWT 签名验证缺陷", ImpactCN: "身份伪造", FixCN: "JWT 强制算法白名单与签名验证"},
	"CWE-295":  {NameCN: "证书校验缺失", ImpactCN: "中间人攻击(MITM)", FixCN: "严格证书校验(禁用跳过校验选项)"},
	"CWE-352":  {NameCN: "跨站请求伪造(CSRF)", ImpactCN: "受害者身份执行恶意操作", FixCN: "启用 CSRF Token/同源校验"},
	"CWE-862":  {NameCN: "越权访问(缺失授权检查)", ImpactCN: "越权操作", FixCN: "对每个端点补授权检查(资源归属校验)"},
	"CWE-639":  {NameCN: "水平越权(IDOR)", ImpactCN: "越权访问他人数据", FixCN: "以当前会话身份为资源归属基准,禁止直接引用对象 ID"},
	"CWE-470":  {NameCN: "不安全反射/动态加载", ImpactCN: "任意类加载/反射调用", FixCN: "反射/动态加载目标白名单化,禁止外部可控符号名"},
	"CWE-601":  {NameCN: "开放重定向", ImpactCN: "钓鱼跳转", FixCN: "重定向目标白名单/相对路径校验"},
	"CWE-1321": {NameCN: "原型污染/JSON 污染", ImpactCN: "原型链污染导致属性注入", FixCN: "合并操作过滤 __proto__/constructor 键或使用不可变合并"},
	"CWE-93":   {NameCN: "注入(CRLF/JSON 上下文)", ImpactCN: "响应拆分/文档结构破坏", FixCN: "使用序列化库构造 JSON,对 JSONP/头部值做白名单"},
	"CWE-940":  {NameCN: "提示词注入", ImpactCN: "LLM 行为操纵", FixCN: "提示词内容隔离与指令优先级声明,不可信内容标注"},
	"CWE-119":  {NameCN: "内存破坏", ImpactCN: "内存破坏/代码执行", FixCN: "替换不安全 C API 为安全替代(snprintf/strlcpy),边界校验"},
	"CWE-121":  {NameCN: "栈溢出", ImpactCN: "栈溢出导致控制流劫持", FixCN: "栈缓冲大小校验,避免可变长栈分配"},
	"CWE-122":  {NameCN: "堆溢出", ImpactCN: "堆溢出导致控制流劫持", FixCN: "分配大小校验与越界写入防护"},
	"CWE-134":  {NameCN: "格式化字符串", ImpactCN: "任意内存读写", FixCN: "格式化字符串固定字面量,禁止用户控 format"},
	"CWE-415":  {NameCN: "双重释放", ImpactCN: "双重释放导致崩溃/利用", FixCN: "释放后置空指针,统一所有权管理"},
	"CWE-416":  {NameCN: "释放后使用(UAF)", ImpactCN: "释放后使用导致代码执行", FixCN: "生命周期管理(智能指针),释放后禁止引用"},
	"CWE-427":  {NameCN: "DLL 劫持/搜索路径劫持", ImpactCN: "恶意 DLL 加载", FixCN: "加载前绝对路径化 + 签名校验"},
	"CWE-426":  {NameCN: "不可信搜索路径", ImpactCN: "不可信代码加载", FixCN: "搜索路径固定化,禁用相对路径加载"},
	"CWE-114":  {NameCN: "进程控制(动态加载路径)", ImpactCN: "进程控制/劫持", FixCN: "外部可控路径禁入进程/库加载 API"},
	"CWE-73":   {NameCN: "外部控制文件名/路径", ImpactCN: "路径/文件名外部可控", FixCN: "文件名白名单,禁止外部控路径来源"},
	"CWE-770":  {NameCN: "资源耗尽(DoS)", ImpactCN: "服务不可用(DoS)", FixCN: "资源限制(大小/深度/超时)"},
	"CWE-209":  {NameCN: "信息泄露", ImpactCN: "敏感信息泄露", FixCN: "错误响应统一脱敏,禁止堆栈外泄"},
	"CWE-259":  {NameCN: "弱口令/默认口令", ImpactCN: "账户接管", FixCN: "强制强口令策略与默认口令修改"},
	"CWE-331":  {NameCN: "随机性不足", ImpactCN: "可预测随机值被利用", FixCN: "使用密码学安全随机源"},
	"CWE-444":  {NameCN: "请求走私", ImpactCN: "请求走私攻击", FixCN: "前端反代统一解析策略,禁用走私差异"},
}

// severityCVSS maps a severity label (case-insensitive) to a CVSS 3.1 vector.
var severityCVSS = map[string]string{
	"CRITICAL": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	"HIGH":     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
	"MEDIUM":   "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
	"LOW":      "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",
	"INFO":     "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N",
}

// DefaultCVSS is returned by SeverityCVSS for unknown severities.
const DefaultCVSS = "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"

// CWEKnowledgeFor returns the knowledge entry for a CWE id (e.g. "cwe-89" or
// "CWE-89"). The second result is false when the id is not in the knowledge
// base (unknown or malformed ids fall through unchanged).
func CWEKnowledgeFor(cwe string) (CWEKnowledge, bool) {
	normalized := strings.ToUpper(strings.TrimSpace(cwe))
	knowledge, ok := cweKnowledgeCN[normalized]
	return knowledge, ok
}

// SeverityCVSS maps a severity label to its CVSS 3.1 vector, falling back to
// DefaultCVSS for unknown labels.
func SeverityCVSS(severity string) string {
	normalized := strings.ToUpper(strings.TrimSpace(severity))
	if vector, ok := severityCVSS[normalized]; ok {
		return vector
	}
	return DefaultCVSS
}
