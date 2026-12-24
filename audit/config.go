package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
)

// Audit source types (tasks.audit_config.source_type).
const (
	SourceGit   = "git"
	SourceLocal = "local"
	SourceZip   = "zip"
)

// Audit depth levels. Depth controls the default round budget and whether the
// CodeGraph structural backend may be disabled.
const (
	DepthQuick    = "quick"
	DepthStandard = "standard"
	DepthDeep     = "deep"
)

// CWE scope values (tasks.audit_config.cwe_scope).
const (
	CWEScopeCore     = "core"
	CWEScopeFull     = "full"
	CWEScopeExplicit = "explicit"
)

// Engine names understood by the audit director.
const (
	EngineCodeGraph = "codegraph"
	EngineCodeQL    = "codeql"
	EngineJoern     = "joern"
)

const (
	WorkerBackendBuiltin    = "builtin"
	WorkerBackendCodex      = "codex"
	WorkerBackendOpenCode   = "opencode"
	WorkerBackendClaudeCode = "claudecode"
	WorkerBackendCursor     = "cursor"
	WorkerBackendPi         = "pi"
	WorkerBackendCustom     = "custom"

	WorkerModeStatic     = "static"
	WorkerModePrivileged = "privileged"

	DefaultWorkerTimeoutSeconds = 3600
	MaxWorkerTimeoutSeconds     = 24 * 60 * 60
	WorkerCwdWorkspace          = "{{workspace}}"
)

const (
	minAuditRounds = 1
	maxAuditRounds = 10
)

var cweIDPattern = regexp.MustCompile(`^CWE-[0-9]+$`)

// Config is the frozen, create-time configuration of a code-audit task. It is
// stored verbatim in tasks.audit_config and consumed by the audit director.
type Config struct {
	SourceType    string               `json:"source_type"` // git|local|zip
	RepoURL       string               `json:"repo_url,omitempty"`
	Ref           string               `json:"ref,omitempty"`
	LocalPath     string               `json:"local_path,omitempty"`
	UploadID      string               `json:"upload_id,omitempty"`
	Depth         string               `json:"depth"`     // quick|standard|deep
	CWEScope      string               `json:"cwe_scope"` // core|full|explicit
	CWEIDs        []string             `json:"cwe_ids,omitempty"`
	Languages     []string             `json:"languages,omitempty"`
	MaxRounds     int                  `json:"max_rounds"`
	Engines       map[string]string    `json:"engines,omitempty"` // codegraph: required|auto|off; codeql,joern: auto|off
	Budgets       map[string]any       `json:"budgets,omitempty"`
	Worker        *WorkerConfig        `json:"worker,omitempty"`
	DynamicVerify *DynamicVerifyConfig `json:"dynamic_verify,omitempty"`
	IncludeTests  bool                 `json:"include_tests,omitempty"`
	IncludeVendor bool                 `json:"include_vendor,omitempty"`
}

// DynamicVerifyConfig selects the IAST dynamic-verification runtime (立项 §7).
// Enabling it at creation time does not require the daemon to be reachable;
// availability is checked per run at enqueue time, so a task can be created
// even while the verifier host is offline.
type DynamicVerifyConfig struct {
	Enabled     bool                 `json:"enabled,omitempty"`
	Languages   []string             `json:"languages,omitempty"` // eligible languages ("" = any)
	MaxFindings int                  `json:"max_findings,omitempty"`
	Budget      *DynamicVerifyBudget `json:"budget,omitempty"`
	// Image is the allowlisted container image name on the daemon host.
	Image string `json:"image,omitempty"`
	// App carries the runnable artifact on the daemon host (M0: prebuilt jar).
	App *DynamicVerifyApp `json:"app,omitempty"`
	// Entries override the built-in replay entry templates per CWE, keyed by
	// CWE id. Real applications expose different routes than the demo testapp;
	// empty fields fall back to the built-in template values.
	Entries map[string]*DynamicVerifyEntryConfig `json:"entries,omitempty"`
	// Services are trusted dependency containers (e.g. MySQL sidecar) started
	// on the same isolated bridge as the app. They are reached by container
	// name via docker DNS; bridge-local traffic is ACCEPTed by the isolation
	// rules while external egress stays denied. M1 addition (立项 M1-1).
	Services []DynamicVerifyService `json:"services,omitempty"`
	// AutoAppeal (M7-4) promotes partially_confirmed verdicts to confirmed
	// when the replay responses echo the taint token (ResponseRecord.TokenEcho).
	// Off by default: the four-state semantics stay unchanged unless asked.
	AutoAppeal bool `json:"auto_appeal,omitempty"`
}

// DynamicVerifyService is one trusted sidecar container for a verification run.
type DynamicVerifyService struct {
	// Name is the docker container name, which doubles as the DNS hostname the
	// app uses (e.g. "mysql-svc" → jdbc:mysql://mysql-svc:3306/...).
	Name string `json:"name"`
	// Image must be present locally on the daemon host (no pulls). The
	// allowlist check applies to service images too.
	Image string `json:"image"`
	// Command overrides the image command (argv-only). Empty = image default.
	Command []string `json:"command,omitempty"`
	// Env is the service environment (e.g. MYSQL_ROOT_PASSWORD).
	Env map[string]string `json:"env,omitempty"`
	// Files are read-only mounts, container path => host path (e.g. an init
	// SQL seed file).
	Files map[string]string `json:"files,omitempty"`
	// ReadyPort, when > 0, is a TCP port the daemon dials until the service
	// accepts connections before the app starts. 0 = no readiness wait.
	ReadyPort int `json:"ready_port,omitempty"`
}

// DynamicVerifyEntryConfig overrides one built-in replay entry template.
type DynamicVerifyEntryConfig struct {
	Method        string `json:"method,omitempty"`
	Path          string `json:"path,omitempty"`
	TaintPosition string `json:"taint_position,omitempty"`
	QueryParam    string `json:"query_param,omitempty"`
	BodyTemplate  string `json:"body_template,omitempty"`
	// ContentType is the request Content-Type header for body-carrying
	// entries (e.g. "application/json" for @RequestBody bindings, or
	// "multipart/form-data; boundary=..." for multipart writes). Empty keeps
	// the daemon default (text/plain for string bodies).
	ContentType string `json:"content_type,omitempty"`
	// Headers are static request headers replayed on both the baseline and the
	// injection requests. A value containing "$PAYLOAD" receives each payload
	// value verbatim, which covers business-defined auth/context headers:
	//   Authorization: Bearer $PAYLOAD
	//   X-Forwarded-For: $PAYLOAD
	//   X-Custom-Context: $PAYLOAD
	// Exercise such sinks by setting taint_position to header:<name> or by
	// templating the header here; cookies are supported via
	// taint_position=cookie:<name> (or a literal Cookie header).
	Headers map[string]string `json:"headers,omitempty"`
	// Encode optionally percent-encodes payload values before injection
	// ("url" = url.QueryEscape). Non-query injection points only: body
	// templates and header/cookie values, where the channel restricts
	// characters (RFC 6265 cookie-octet excludes '/', ';', '=' ...) and the
	// app decodes on arrival (URLDecoder.decode). Empty keeps values verbatim.
	// M6-4 addition.
	Encode string `json:"encode,omitempty"`
	// TaintMulti (M7-2) injects a second same-name value carrying the payload
	// after a benign filler, for apps that read array/multi-value channels:
	//   query   x=benign&x=<payload>      (getParameterValues("x")[1])
	//   header  X: benign + X: <payload>  (getHeaders("x") second value)
	//   cookie  x=benign; x=<payload>     (getCookies()[1])
	// Off by default (single-value injection, the historical behavior).
	TaintMulti bool `json:"taint_multi,omitempty"`
}

// NormalizeDynamicVerifyEntryConfig trims one replay entry and fills method /
// taint-position defaults. It is shared by task-level config normalization and
// per-request entry overrides (M6-1). Returns nil when the entry has no route.
func NormalizeDynamicVerifyEntryConfig(e *DynamicVerifyEntryConfig) *DynamicVerifyEntryConfig {
	if e == nil {
		return nil
	}
	ee := *e
	ee.Method = strings.ToUpper(strings.TrimSpace(ee.Method))
	ee.Path = strings.TrimSpace(ee.Path)
	ee.TaintPosition = strings.TrimSpace(ee.TaintPosition)
	ee.QueryParam = strings.TrimSpace(ee.QueryParam)
	ee.BodyTemplate = strings.TrimSpace(ee.BodyTemplate)
	ee.ContentType = strings.TrimSpace(ee.ContentType)
	ee.Encode = strings.ToLower(strings.TrimSpace(ee.Encode))
	if ee.Encode != "" && ee.Encode != "url" {
		ee.Encode = "" // unknown encoders are dropped (validate rejects them)
	}
	if len(ee.Headers) > 0 {
		headers := make(map[string]string, len(ee.Headers))
		for k, v := range ee.Headers {
			k, v = strings.TrimSpace(k), strings.TrimSpace(v)
			if k == "" {
				continue
			}
			headers[k] = v
		}
		ee.Headers = headers
	}
	if ee.Path == "" {
		return nil // no route → unusable
	}
	if ee.Method == "" {
		ee.Method = "GET"
	}
	if ee.TaintPosition == "" {
		ee.TaintPosition = "query"
	}
	return &ee
}

// ValidateDynamicVerifyEntryConfig validates one normalized replay entry. Used
// for task-level entries and for per-request overrides (M6-1).
func ValidateDynamicVerifyEntryConfig(e *DynamicVerifyEntryConfig) error {
	if e == nil {
		return errors.New("dynamic_verify entry 不能为空")
	}
	return validateDynamicVerifyEntry(e, "override")
}

// DynamicVerifyBudget bounds a single verification run.
type DynamicVerifyBudget struct {
	MaxContainersPerFinding int `json:"max_containers_per_finding,omitempty"`
	TimeoutS                int `json:"timeout_s,omitempty"`
	MemoryMB                int `json:"memory_mb,omitempty"`
	// CPUs limits the app container. Real apps (Spring Boot under the
	// instrumenting agent) boot several minutes slower at 1 CPU; raise it for
	// E2E-style verification of full applications. Default 1.
	CPUs float64 `json:"cpus,omitempty"`
}

// DynamicVerifyApp names the M0 runnable artifact (a prebuilt app jar on the
// daemon host) and the port the app listens on inside the container.
type DynamicVerifyApp struct {
	Jar      string `json:"jar,omitempty"`       // host path of the app jar (daemon host)
	Port     int    `json:"port,omitempty"`      // app listen port inside the container
	AgentJar string `json:"agent_jar,omitempty"` // host path of verifier-agent.jar (daemon host)
	// AgentBootJar is the bootstrap helper jar (verifier-boot.jar) on the
	// daemon host; default: sibling of AgentJar. The agent resolves it next
	// to its own jar inside the container, so both must be deployed together.
	AgentBootJar string `json:"agent_boot_jar,omitempty"`
	// SinksTsv is the rule-derived sink manifest (verifier-sinks.tsv) on the
	// daemon host. It is deliberately NOT embedded in the agent jar (JDK8
	// launchers abort -javaagent on jars carrying a large extra entry); the
	// daemon mounts it read-only and points the agent at it via -Dartex.sinks.tsv.
	// Empty = the agent uses only its bootstrap sink table.
	SinksTsv string `json:"sinks_tsv,omitempty"`
	// Command overrides the container command (default: java -jar <jar> <port>).
	// Real applications need runtime-specific flags, e.g. a JDK8 path or
	// --spring.config.location; argv-only, never a shell string.
	Command []string `json:"command,omitempty"`
	// Files are extra read-only mounts, container path => host path. The app
	// jar itself is always mounted at /app/app.jar; use Files for external
	// config (e.g. {"<container>": "<host>"}).
	Files map[string]string `json:"files,omitempty"`
	// ReadyTimeoutS is how long the daemon waits for the app's HTTP endpoint
	// before declaring blocked. 0 = default (180s). Real applications under
	// the instrumenting agent need headroom beyond the 60s of the M0 testapp.
	ReadyTimeoutS int `json:"ready_timeout_s,omitempty"`
}

const (
	DefaultDynamicVerifyMaxFindings   = 10
	DefaultDynamicVerifyTimeoutS      = 300
	DefaultDynamicVerifyMemoryMB      = 2048
	DefaultDynamicVerifyCPUs          = 1
	DefaultDynamicVerifyReadyTimeoutS = 180
	DefaultDynamicVerifyAppPort       = 8788
	DefaultDynamicVerifyImage         = "artex-kali-audit:feat-code-audit-p0"
	DefaultDynamicVerifyAgentJar      = "/opt/verifier/verifier-agent.jar"
	// DefaultDynamicVerifyAgentBootJar is the default sibling boot jar.
	DefaultDynamicVerifyAgentBootJar = "/opt/verifier/verifier-boot.jar"
)

// WorkerConfig selects and parameterizes the task's worker runtime. External
// CLI backends are argv-only; ARTEX never builds a shell string from them.
type WorkerConfig struct {
	Backend        string            `json:"backend,omitempty"`
	Mode           string            `json:"mode,omitempty"`
	Command        string            `json:"command,omitempty"`
	Args           []string          `json:"args,omitempty"`
	Cwd            string            `json:"cwd,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	TimeoutSeconds int               `json:"timeout_seconds,omitempty"`
	AutoConfirm    bool              `json:"auto_confirm,omitempty"`
}

// DefaultConfig returns the default audit configuration for a depth. An empty
// or unknown depth falls back to deep so callers always get a usable config.
func DefaultConfig(depth string) Config {
	depth = normalizeDepthValue(depth)
	if !validDepth(depth) {
		depth = DepthDeep
	}
	return Config{
		Depth:     depth,
		CWEScope:  CWEScopeCore,
		MaxRounds: roundsForDepth(depth),
		Engines:   defaultEngines(),
	}
}

// NormalizeConfig fills defaults and canonicalizes a config. It is idempotent.
//
// Unknown languages are intentionally retained as trimmed lowercase strings:
// the design allows unsupported languages to create a task that records an
// explicit "language not supported" coverage gap rather than failing creation.
// Recognized language aliases are mapped to their canonical identifier by
// NormalizeLanguage and duplicates are removed while preserving first-seen
// order.
func NormalizeConfig(c Config) Config {
	c.SourceType = strings.ToLower(strings.TrimSpace(c.SourceType))
	c.RepoURL = strings.TrimSpace(c.RepoURL)
	c.Ref = strings.TrimSpace(c.Ref)
	c.LocalPath = strings.TrimSpace(c.LocalPath)
	c.UploadID = strings.TrimSpace(c.UploadID)

	c.Depth = normalizeDepthValue(c.Depth)
	if c.Depth == "" {
		c.Depth = DepthDeep
	}

	c.CWEScope = strings.ToLower(strings.TrimSpace(c.CWEScope))
	if c.CWEScope == "" {
		c.CWEScope = CWEScopeCore
	}

	if c.MaxRounds == 0 {
		c.MaxRounds = roundsForDepth(c.Depth)
	}

	c.CWEIDs = normalizeCWEIDs(c.CWEIDs)
	c.Languages = normalizeLanguages(c.Languages)
	c.Engines = normalizeEngines(c.Engines)
	c.Worker = NormalizeWorkerConfig(c.Worker)
	c.DynamicVerify = NormalizeDynamicVerifyConfig(c.DynamicVerify)
	if c.Budgets != nil {
		budgets := make(map[string]any, len(c.Budgets))
		for name, value := range c.Budgets {
			budgets[name] = value
		}
		c.Budgets = budgets
	}
	return c
}

func NormalizeWorkerConfig(worker *WorkerConfig) *WorkerConfig {
	if worker == nil {
		return nil
	}
	out := *worker
	out.Backend = strings.ToLower(strings.TrimSpace(out.Backend))
	out.Mode = strings.ToLower(strings.TrimSpace(out.Mode))
	out.Command = strings.TrimSpace(out.Command)
	out.Args = normalizeWorkerArgs(out.Args)
	out.Cwd = strings.TrimSpace(out.Cwd)
	if out.Backend == "" {
		out.Backend = WorkerBackendBuiltin
	}
	if out.Mode == "" {
		out.Mode = WorkerModeStatic
	}
	if out.Cwd == "" {
		out.Cwd = WorkerCwdWorkspace
	}
	if out.TimeoutSeconds == 0 {
		out.TimeoutSeconds = DefaultWorkerTimeoutSeconds
	}
	if out.Env != nil {
		env := make(map[string]string, len(out.Env))
		for key, value := range out.Env {
			env[strings.TrimSpace(key)] = value
		}
		out.Env = env
	}
	return &out
}

func normalizeWorkerArgs(args []string) []string {
	out := make([]string, 0, len(args))
	for _, arg := range args {
		out = append(out, strings.TrimSpace(arg))
	}
	return out
}

// NormalizeDynamicVerifyConfig fills IAST dynamic-verification defaults. A nil
// config stays nil (dynamic verification disabled).
func NormalizeDynamicVerifyConfig(cfg *DynamicVerifyConfig) *DynamicVerifyConfig {
	if cfg == nil {
		return nil
	}
	out := *cfg
	out.Languages = normalizeLanguages(out.Languages)
	out.Image = strings.TrimSpace(out.Image)
	if out.Enabled {
		if out.MaxFindings == 0 {
			out.MaxFindings = DefaultDynamicVerifyMaxFindings
		}
		if out.Image == "" {
			out.Image = DefaultDynamicVerifyImage
		}
	}
	if out.Budget == nil {
		out.Budget = &DynamicVerifyBudget{}
	}
	{
		budget := *out.Budget
		if budget.TimeoutS == 0 {
			budget.TimeoutS = DefaultDynamicVerifyTimeoutS
		}
		if budget.MemoryMB == 0 {
			budget.MemoryMB = DefaultDynamicVerifyMemoryMB
		}
		if budget.MaxContainersPerFinding == 0 {
			budget.MaxContainersPerFinding = 1
		}
		if budget.CPUs <= 0 {
			budget.CPUs = DefaultDynamicVerifyCPUs
		}
		out.Budget = &budget
	}
	if out.App != nil {
		app := *out.App
		app.Jar = strings.TrimSpace(app.Jar)
		app.AgentJar = strings.TrimSpace(app.AgentJar)
		app.AgentBootJar = strings.TrimSpace(app.AgentBootJar)
		app.SinksTsv = strings.TrimSpace(app.SinksTsv)
		if app.Port == 0 {
			app.Port = DefaultDynamicVerifyAppPort
		}
		if app.ReadyTimeoutS == 0 {
			app.ReadyTimeoutS = DefaultDynamicVerifyReadyTimeoutS
		}
		if app.AgentJar == "" {
			app.AgentJar = DefaultDynamicVerifyAgentJar
		}
		if app.AgentBootJar == "" {
			// The agent locates its bootstrap helper next to its own jar.
			app.AgentBootJar = filepath.Join(filepath.Dir(app.AgentJar), "verifier-boot.jar")
		}
		if len(app.Command) > 0 {
			command := make([]string, 0, len(app.Command))
			for _, arg := range app.Command {
				if arg = strings.TrimSpace(arg); arg != "" {
					command = append(command, arg)
				}
			}
			app.Command = command
		}
		if len(app.Files) > 0 {
			files := make(map[string]string, len(app.Files))
			for containerPath, hostPath := range app.Files {
				containerPath = strings.TrimSpace(containerPath)
				hostPath = strings.TrimSpace(hostPath)
				if containerPath != "" && hostPath != "" {
					files[containerPath] = hostPath
				}
			}
			app.Files = files
		}
		out.App = &app
	}
	if len(out.Entries) > 0 {
		entries := make(map[string]*DynamicVerifyEntryConfig, len(out.Entries))
		for cwe, e := range out.Entries {
			if ee := NormalizeDynamicVerifyEntryConfig(e); ee != nil {
				entries[cwe] = ee
			}
		}
		out.Entries = entries
	}
	if len(out.Services) > 0 {
		services := make([]DynamicVerifyService, 0, len(out.Services))
		for _, s := range out.Services {
			s.Name = strings.TrimSpace(s.Name)
			s.Image = strings.TrimSpace(s.Image)
			cmd := make([]string, 0, len(s.Command))
			for _, arg := range s.Command {
				if arg = strings.TrimSpace(arg); arg != "" {
					cmd = append(cmd, arg)
				}
			}
			s.Command = cmd
			if len(s.Env) > 0 {
				env := make(map[string]string, len(s.Env))
				for k, v := range s.Env {
					k = strings.TrimSpace(k)
					if k == "" {
						continue
					}
					env[k] = v
				}
				s.Env = env
			}
			if len(s.Files) > 0 {
				files := make(map[string]string, len(s.Files))
				for ctr, host := range s.Files {
					ctr, host = strings.TrimSpace(ctr), strings.TrimSpace(host)
					if ctr == "" || host == "" {
						continue
					}
					files[ctr] = host
				}
				s.Files = files
			}
			if s.Name == "" || s.Image == "" {
				continue // drop malformed entries rather than fail the whole config
			}
			services = append(services, s)
		}
		out.Services = services
	}
	return &out
}

// validateDynamicVerifyConfig validates structure only: whether the daemon and
// the artifact actually exist is checked at enqueue time.
func validateDynamicVerifyConfig(cfg *DynamicVerifyConfig) error {
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	if cfg.MaxFindings < 1 || cfg.MaxFindings > 50 {
		return errors.New("dynamic_verify.max_findings 必须在 1..50 之间")
	}
	if cfg.Image == "" {
		return errors.New("dynamic_verify.image 不能为空")
	}
	if cfg.Budget != nil {
		if cfg.Budget.TimeoutS < 0 || cfg.Budget.TimeoutS > 3600 {
			return errors.New("dynamic_verify.budget.timeout_s 必须在 0..3600 之间")
		}
		if cfg.Budget.MemoryMB < 0 || cfg.Budget.MemoryMB > 32768 {
			return errors.New("dynamic_verify.budget.memory_mb 必须在 0..32768 之间")
		}
	}
	if cfg.App != nil && (cfg.App.Port < 1 || cfg.App.Port > 65535) {
		return errors.New("dynamic_verify.app.port 必须在 1..65535 之间")
	}
	if cfg.App != nil && len(cfg.App.Command) > 0 && strings.TrimSpace(cfg.App.Command[0]) == "" {
		return errors.New("dynamic_verify.app.command 首项不能为空")
	}
	for cwe, e := range cfg.Entries {
		if e == nil {
			continue
		}
		if err := validateDynamicVerifyEntry(e, cwe); err != nil {
			return err
		}
	}
	seen := make(map[string]bool, len(cfg.Services))
	for _, s := range cfg.Services {
		name := strings.TrimSpace(s.Name)
		if name == "" {
			return errors.New("dynamic_verify.services[].name 不能为空")
		}
		if seen[name] {
			return fmt.Errorf("dynamic_verify.services: 容器名 %q 重复", name)
		}
		seen[name] = true
		if strings.TrimSpace(s.Image) == "" {
			return fmt.Errorf("dynamic_verify.services[%s].image 不能为空", name)
		}
		if s.ReadyPort < 0 || s.ReadyPort > 65535 {
			return fmt.Errorf("dynamic_verify.services[%s].ready_port 必须在 0..65535 之间", name)
		}
	}
	return nil
}

// validateDynamicVerifyEntry validates one replay entry (task-level or
// per-request override). cwe names the context for error messages.
func validateDynamicVerifyEntry(e *DynamicVerifyEntryConfig, cwe string) error {
	if !strings.HasPrefix(strings.TrimSpace(e.Path), "/") {
		return fmt.Errorf("dynamic_verify.entries[%s].path 必须以 / 开头", cwe)
	}
	pos := strings.TrimSpace(e.TaintPosition)
	switch pos {
	case "", "query", "body", "path":
	default:
		name := ""
		switch {
		case strings.HasPrefix(pos, "header:"):
			name = strings.TrimPrefix(pos, "header:")
		case strings.HasPrefix(pos, "cookie:"):
			name = strings.TrimPrefix(pos, "cookie:")
		default:
			return fmt.Errorf("dynamic_verify.entries[%s].taint_position 必须是 query|body|path|header:<name>|cookie:<name>", cwe)
		}
		if !headerTokenName(name) {
			return fmt.Errorf("dynamic_verify.entries[%s].taint_position %q 的头/ Cookie 名非法", cwe, pos)
		}
	}
	if enc := strings.ToLower(strings.TrimSpace(e.Encode)); enc != "" && enc != "url" {
		return fmt.Errorf("dynamic_verify.entries[%s].encode 必须是空或 \"url\"，实际 %q", cwe, e.Encode)
	}
	for k, v := range e.Headers {
		if !headerTokenName(k) {
			return fmt.Errorf("dynamic_verify.entries[%s].headers 头名 %q 非法", cwe, k)
		}
		if strings.ContainsAny(v, "\r\n") {
			return fmt.Errorf("dynamic_verify.entries[%s].headers[%s] 不能包含 CR/LF", cwe, k)
		}
	}
	return nil
}

// ValidateConfig validates an audit config. The config is normalized first, so
// callers may pass a partially populated config (for example only source_type)
// and receive depth/round/engine defaults. Allowed local roots are matched
// lexically against the absolute, cleaned local path; the ingest stage must
// still resolve symlinks before reading files.
func ValidateConfig(c Config, allowedLocalRoots []string) error {
	c = NormalizeConfig(c)

	switch c.SourceType {
	case "":
		return errors.New("source_type 必填（git|local|zip）")
	case SourceGit:
		if err := validateGitRepoURL(c.RepoURL); err != nil {
			return err
		}
	case SourceLocal:
		if err := validateLocalPath(c.LocalPath, allowedLocalRoots); err != nil {
			return err
		}
	case SourceZip:
		if c.UploadID == "" {
			return errors.New("zip 审计必须提供 upload_id")
		}
	default:
		return fmt.Errorf("不支持的 source_type %q（必须是 git|local|zip）", c.SourceType)
	}

	if !validDepth(c.Depth) {
		return fmt.Errorf("无效的 depth %q（quick|standard|deep）", c.Depth)
	}

	switch c.CWEScope {
	case CWEScopeCore, CWEScopeFull:
	case CWEScopeExplicit:
		if len(c.CWEIDs) == 0 {
			return errors.New("cwe_scope=explicit 时必须提供 cwe_ids")
		}
		for _, id := range c.CWEIDs {
			if !cweIDPattern.MatchString(id) {
				return fmt.Errorf("无效的 CWE 编号 %q（应形如 CWE-89）", id)
			}
		}
	default:
		return fmt.Errorf("无效的 cwe_scope %q（core|full|explicit）", c.CWEScope)
	}

	if c.MaxRounds < minAuditRounds || c.MaxRounds > maxAuditRounds {
		return fmt.Errorf("max_rounds 必须在 %d..%d 之间", minAuditRounds, maxAuditRounds)
	}

	for name, value := range c.Engines {
		var allowed string
		switch name {
		case EngineCodeGraph:
			allowed = "required|auto|off"
		case EngineCodeQL, EngineJoern:
			// CodeQL/Joern are optional enrichment engines; only CodeGraph is a
			// required structural-analysis base (for deep audits).
			allowed = "auto|off"
		default:
			return fmt.Errorf("未知的审计引擎 %q", name)
		}
		if value != "auto" && value != "off" && !(name == EngineCodeGraph && value == "required") {
			return fmt.Errorf("无效的 %s 引擎配置 %q（%s）", name, value, allowed)
		}
	}

	if c.Depth == DepthDeep && c.Engines[EngineCodeGraph] == "off" {
		return errors.New("depth=deep 时 engines.codegraph 不能为 off")
	}

	for name, value := range c.Budgets {
		if err := validateBudgetValue(name, value); err != nil {
			return err
		}
	}
	if err := ValidateWorkerConfig(c.Worker); err != nil {
		return err
	}
	if err := validateDynamicVerifyConfig(c.DynamicVerify); err != nil {
		return err
	}
	return nil
}

func ValidateWorkerConfig(worker *WorkerConfig) error {
	if worker == nil {
		return nil
	}
	switch worker.Backend {
	case WorkerBackendBuiltin:
		if worker.Command != "" || len(worker.Args) > 0 || len(worker.Env) > 0 {
			return errors.New("builtin worker 不支持 command/args/env")
		}
	case WorkerBackendCodex, WorkerBackendOpenCode, WorkerBackendClaudeCode,
		WorkerBackendCursor, WorkerBackendPi, WorkerBackendCustom:
	default:
		return fmt.Errorf("未知的 worker backend %q", worker.Backend)
	}
	switch worker.Mode {
	case WorkerModeStatic, WorkerModePrivileged:
	default:
		return fmt.Errorf("无效的 worker mode %q（static|privileged）", worker.Mode)
	}
	if worker.Backend != WorkerBackendBuiltin {
		if worker.Command == "" {
			return errors.New("worker command 必填")
		}
		if len(worker.Args) == 0 {
			return errors.New("worker args 必填")
		}
	}
	for _, arg := range worker.Args {
		if err := validateWorkerPlaceholder(arg); err != nil {
			return err
		}
	}
	if worker.TimeoutSeconds < 0 || worker.TimeoutSeconds > MaxWorkerTimeoutSeconds {
		return fmt.Errorf("worker timeout_seconds 必须在 0..%d 之间", MaxWorkerTimeoutSeconds)
	}
	for key := range worker.Env {
		if strings.TrimSpace(key) == "" {
			return errors.New("worker env key 不能为空")
		}
	}
	return nil
}

func validateWorkerPlaceholder(arg string) error {
	for {
		start := strings.Index(arg, "{{")
		if start < 0 {
			return nil
		}
		end := strings.Index(arg[start:], "}}")
		if end < 0 {
			return nil
		}
		name := strings.TrimSpace(arg[start+2 : start+end])
		switch name {
		case "task_id", "intent_id", "workspace", "snapshot_root", "prompt", "input_file", "output_file", "schema_file":
		default:
			return fmt.Errorf("不支持的 worker 占位符 {{%s}}", name)
		}
		arg = arg[start+end+2:]
	}
}

func normalizeDepthValue(depth string) string {
	return strings.ToLower(strings.TrimSpace(depth))
}

func validDepth(depth string) bool {
	switch depth {
	case DepthQuick, DepthStandard, DepthDeep:
		return true
	}
	return false
}

func roundsForDepth(depth string) int {
	switch depth {
	case DepthQuick:
		return 1
	case DepthStandard:
		return 3
	default:
		return 5
	}
}

func defaultEngines() map[string]string {
	return map[string]string{
		EngineCodeGraph: "required",
		EngineCodeQL:    "auto",
		EngineJoern:     "auto",
	}
}

func normalizeEngines(engines map[string]string) map[string]string {
	out := defaultEngines()
	for rawName, rawValue := range engines {
		name := strings.ToLower(strings.TrimSpace(rawName))
		value := strings.ToLower(strings.TrimSpace(rawValue))
		if value == "" {
			switch name {
			case EngineCodeGraph, EngineCodeQL, EngineJoern:
				// Empty value for a known engine means "use the default".
				continue
			}
			// Preserve unknown names so ValidateConfig can reject them even
			// when their value was empty.
		}
		out[name] = value
	}
	return out
}

func normalizeCWEIDs(ids []string) []string {
	if len(ids) == 0 {
		return nil
	}
	out := make([]string, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		id = strings.ToUpper(strings.TrimSpace(id))
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

func normalizeLanguages(languages []string) []string {
	if len(languages) == 0 {
		return nil
	}
	out := make([]string, 0, len(languages))
	seen := make(map[string]struct{}, len(languages))
	for _, language := range languages {
		language = strings.TrimSpace(language)
		if language == "" {
			continue
		}
		canonical := NormalizeLanguage(language)
		if canonical == "" {
			canonical = strings.ToLower(language)
		}
		if _, ok := seen[canonical]; ok {
			continue
		}
		seen[canonical] = struct{}{}
		out = append(out, canonical)
	}
	return out
}

// containsUserInfoControl reports whether decoded URL userinfo contains a
// control character. Encoded controls are rejected before the value reaches
// git, which could otherwise decode them into a credential or option-like
// username.
func containsUserInfoControl(value string) bool {
	for _, r := range value {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func validateGitRepoURL(repoURL string) error {
	if repoURL == "" {
		return errors.New("git 审计必须提供 repo_url")
	}
	if strings.ContainsAny(repoURL, " \t\r\n") {
		return errors.New("git 仓库 URL 不能包含空白字符")
	}
	lower := strings.ToLower(repoURL)
	switch {
	case strings.HasPrefix(lower, "file://"):
		return errors.New("git 仓库只允许 https 或 ssh（禁止 file://）")
	case strings.HasPrefix(lower, "ext::"):
		return errors.New("git 仓库只允许 https 或 ssh（禁止 ext::）")
	}
	if strings.Contains(lower, "://") {
		if !strings.HasPrefix(lower, "https://") && !strings.HasPrefix(lower, "ssh://") {
			return errors.New("git 仓库只允许 https 或 ssh")
		}
		parsed, err := url.Parse(repoURL)
		if err != nil {
			return fmt.Errorf("git 仓库 URL 无效: %w", err)
		}
		if parsed.Hostname() == "" {
			return errors.New("git 仓库 URL 缺少主机名")
		}
		if parsed.User != nil {
			decodedUserInfo, err := url.PathUnescape(parsed.User.String())
			if err != nil {
				return errors.New("git 仓库 URL 的用户信息编码无效")
			}
			if _, hasPassword := parsed.User.Password(); hasPassword || strings.Contains(decodedUserInfo, ":") {
				return errors.New("git 仓库 URL 不得包含用户名密码凭据")
			}
			if strings.Contains(decodedUserInfo, "@") || containsUserInfoControl(decodedUserInfo) {
				return errors.New("git 仓库 URL 的用户信息包含非法字符")
			}
			if strings.HasPrefix(lower, "https://") {
				return errors.New("git 仓库 URL 不得包含凭据")
			}
			// ssh://git@host/repo is the standard SSH form, so a bare user is
			// allowed there. Credential material must come from ssh-agent.
		}
		return nil
	}
	// scp-like syntax: user@host:path or host:path.
	return validateSCPLikeRepoURL(repoURL)
}

// validateSCPLikeRepoURL validates the scp-like git URL form that Task 8 will
// hand to git. It rejects option injection (leading "-"), credential-shaped
// userinfo (literal or percent-encoded ":" / "@" / controls), multiple "@"
// separators, empty hosts/paths, and malformed hostnames.
func validateSCPLikeRepoURL(repoURL string) error {
	if strings.HasPrefix(repoURL, "-") {
		return errors.New("git 仓库地址不能以 - 开头")
	}
	// A Windows drive path (C:\repo, C:/repo, C:repo) is source_type=local, not
	// a git remote. Reject it before scp parsing mistakes "C" for a host.
	if len(repoURL) >= 2 && repoURL[1] == ':' &&
		((repoURL[0] >= 'a' && repoURL[0] <= 'z') || (repoURL[0] >= 'A' && repoURL[0] <= 'Z')) {
		return errors.New("git 仓库地址不能使用本地文件路径（本地源码请使用 source_type=local）")
	}
	rest := repoURL
	if at := strings.IndexByte(repoURL, '@'); at >= 0 {
		userinfo := repoURL[:at]
		if userinfo == "" {
			return errors.New("git 仓库 scp 地址缺少用户名")
		}
		decodedUserInfo, err := url.PathUnescape(userinfo)
		if err != nil {
			return errors.New("git 仓库 scp 地址的用户信息编码无效")
		}
		if strings.Contains(decodedUserInfo, ":") {
			return errors.New("git 仓库 scp 地址的用户信息不得包含凭据")
		}
		if strings.Contains(decodedUserInfo, "@") || containsUserInfoControl(decodedUserInfo) || strings.ContainsAny(decodedUserInfo, `/\`) {
			return errors.New("git 仓库 scp 地址格式无效")
		}
		rest = repoURL[at+1:]
		if rest == "" || strings.Contains(rest, "@") {
			return errors.New("git 仓库 scp 地址格式无效")
		}
	}
	colon := strings.IndexByte(rest, ':')
	if colon < 0 {
		return errors.New("git 仓库只允许 https 或 ssh")
	}
	host := rest[:colon]
	repoPath := rest[colon+1:]
	if host == "" || repoPath == "" || !validSCPLikeHost(host) {
		return errors.New("git 仓库 scp 地址缺少有效主机名或路径")
	}
	return nil
}

func validSCPLikeHost(host string) bool {
	if host == "" || len(host) > 253 || strings.HasPrefix(host, "-") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			default:
				return false
			}
		}
	}
	return true
}

func validateLocalPath(localPath string, allowedRoots []string) error {
	if localPath == "" {
		return errors.New("local 审计必须提供 local_path")
	}
	absPath, err := filepath.Abs(localPath)
	if err != nil {
		return fmt.Errorf("local_path 无法解析为绝对路径: %w", err)
	}
	absPath = filepath.Clean(absPath)

	roots := make([]string, 0, len(allowedRoots))
	for _, root := range allowedRoots {
		root = strings.TrimSpace(root)
		if root == "" {
			continue
		}
		absRoot, err := filepath.Abs(root)
		if err != nil {
			continue
		}
		roots = append(roots, filepath.Clean(absRoot))
	}
	if len(roots) == 0 {
		return errors.New("未配置本地审计根目录（请设置 ARTEX_AUDIT_LOCAL_ROOTS）")
	}
	for _, root := range roots {
		if pathWithinRoot(absPath, root) {
			return nil
		}
	}
	return fmt.Errorf("本地目录不在允许范围: %s", absPath)
}

// pathWithinRoot reports whether path is lexically inside root (or equal to it).
func pathWithinRoot(path, root string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if filepath.IsAbs(rel) {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func validateBudgetValue(name string, value any) error {
	var number float64
	switch n := value.(type) {
	case int:
		number = float64(n)
	case int8:
		number = float64(n)
	case int16:
		number = float64(n)
	case int32:
		number = float64(n)
	case int64:
		number = float64(n)
	case uint:
		number = float64(n)
	case uint8:
		number = float64(n)
	case uint16:
		number = float64(n)
	case uint32:
		number = float64(n)
	case uint64:
		number = float64(n)
	case float32:
		number = float64(n)
	case float64:
		number = n
	case json.Number:
		parsed, err := n.Float64()
		if err != nil {
			return fmt.Errorf("budget %q 必须是数字", name)
		}
		number = parsed
	default:
		return fmt.Errorf("budget %q 必须是数字", name)
	}
	if math.IsNaN(number) || math.IsInf(number, 0) || number < 0 {
		return fmt.Errorf("budget %q 必须是非负数字", name)
	}
	return nil
}

// headerTokenName reports whether name is a valid HTTP header/Cookie token
// (RFC 7230 tchar), i.e. safe to replay verbatim from a task config.
func headerTokenName(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", r):
		default:
			return false
		}
	}
	return true
}
