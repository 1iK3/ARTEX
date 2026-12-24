// Package verifier defines the IAST dynamic-verification protocol shared by
// the ARTEX-side orchestrator (server/verifier) and the host-side execution
// daemon (cmd/verifier). The daemon only executes plans and returns raw
// evidence; verdicts are computed by ARTEX from that evidence.
//
// Invariants:
//   - Every command in a Plan is argv-only JSON (no shell strings).
//   - The daemon never talks to the network except the control API on
//     127.0.0.1 and the docker daemon on the host.
//   - Image references in plans must match the daemon's allowlist (by
//     name + digest) or the run fails with ErrImageNotAllowed.
package verifier

import "time"

// Version of the protocol. Bumped on incompatible changes; the daemon
// rejects plans with a mismatched protocol version.
const ProtocolVersion = 1

// ErrImageNotAllowed is returned by the daemon when a plan references an
// image that is not on its allowlist.
const ErrImageNotAllowed = "image_not_allowed"

// ErrToken = authentication failure on the control API.
const ErrToken = "unauthorized"

// ---------------------------------------------------------------- plan ----

// Plan is a single verification run, produced by the ARTEX orchestrator and
// executed by the daemon.
type Plan struct {
	ProtocolVersion int           `json:"protocol_version"`
	RunID           string        `json:"run_id"`             // server-generated, echoed in evidence
	FindingID       int64         `json:"finding_id"`         // provenance
	TaskID          int64         `json:"task_id"`            // provenance
	CWE             string        `json:"cwe"`                // e.g. "CWE-78"
	Image           ImageRef      `json:"image"`              // must be allowlisted by digest
	App             AppSpec       `json:"app"`                // how to run the target application
	Services        []ServiceSpec `json:"services,omitempty"` // dependency containers on the same bridge
	Entry           EntrySpec     `json:"entry"`              // how to build the replay requests
	Payloads        []Payload     `json:"payloads"`           // variants, 1..8
	Probe           ProbeSpec     `json:"probe"`              // agent injection
	Egress          EgressSpec    `json:"egress"`             // outbound isolation
	Budget          Budget        `json:"budget"`
	// Token is the per-run marker embedded in payload values. The daemon
	// marks ProbeTrace.HasToken when a recorded sink param contains it.
	Token  string    `json:"token"`
	Source SourceRef `json:"source"`          // where the target app code comes from
	Notes  []string  `json:"notes,omitempty"` // human-readable provenance
}

// ServiceSpec is a dependency container started on the same bridge network
// as the app (e.g. MySQL for SQL-injection verification). Containers on the
// same bridge reach each other by docker DNS name; bridge-local traffic is
// ACCEPTed by the isolation rules, external egress stays denied.
type ServiceSpec struct {
	// Name is the docker DNS name other containers use to reach this service.
	Name string `json:"name"`
	// Image is pinned like Plan.Image (allowlist + --pull=never).
	Image ImageRef `json:"image"`
	// Command overrides the image entrypoint/command (argv-only).
	Command []string `json:"command,omitempty"`
	// Env merged over the image default.
	Env map[string]string `json:"env,omitempty"`
	// Files maps container paths to host paths of files to mount read-only
	// (e.g. /docker-entrypoint-initdb.d/init.sql for MySQL seeding).
	Files map[string]string `json:"files,omitempty"`
	// Ready is the TCP readiness probe: the daemon waits for the service
	// to accept connections on Port inside the container before starting
	// the app. TimeoutNS bounds the wait.
	Ready ServiceReady `json:"ready,omitempty"`
}

// ServiceReady is the TCP readiness contract for a sidecar service.
type ServiceReady struct {
	Port      int           `json:"port"`                 // TCP port to dial inside the service container
	TimeoutNS time.Duration `json:"timeout_ns,omitempty"` // how long to wait (default 120s)
}

// ImageRef pins an image by digest. The daemon refuses to pull: the image
// must already exist locally (docker run --pull=never).
type ImageRef struct {
	Name   string `json:"name"`   // e.g. "openjdk:8-jre-slim" or "artex-kali-audit:feat-code-audit-p0"
	Digest string `json:"digest"` // sha256:... — empty means "must match allowlist entry exactly"
}

// AppSpec describes how the daemon runs the target application inside the
// verification container.
type AppSpec struct {
	// Command is the argv that starts the app (no shell). The daemon appends
	// nothing but the probe JVM opts via JAVA_TOOL_OPTIONS.
	Command []string `json:"command"`
	// WorkDir inside the container.
	WorkDir string `json:"work_dir,omitempty"`
	// Env is additional environment (merged over the image default).
	Env map[string]string `json:"env,omitempty"`
	// Port the app listens on inside the container (TCP).
	Port int `json:"port"`
	// HealthPath is a GET path that must return 2xx before replay starts.
	HealthPath string `json:"health_path,omitempty"`
	// ReadyTimeout is how long the daemon waits for the health check.
	ReadyTimeout time.Duration `json:"ready_timeout_ns"`
	// Files maps container paths (e.g. /app/upload) to host paths of files
	// that must exist for the run (app jar, config). Read-only mounts.
	Files map[string]string `json:"files,omitempty"`
}

// EntrySpec drives request synthesis: one baseline (no payload injection)
// followed by one variant per Payload.
type EntrySpec struct {
	Method  string            `json:"method"`            // GET/POST/...
	Path    string            `json:"path"`              // e.g. "/exec?cmd="
	Headers map[string]string `json:"headers,omitempty"` // extra headers
	// BodyTemplate with one "$PAYLOAD" placeholder; empty for GET-style.
	BodyTemplate string `json:"body_template,omitempty"`
	// TaintHeader is the header carrying the per-request token that the app
	// echoes into the sink parameter (probe correlation).
	TaintHeader string `json:"taint_header,omitempty"`
	// TaintPosition describes where the payload lands: "query","path","body","header:<name>".
	TaintPosition string `json:"taint_position,omitempty"`
	// QueryParam when TaintPosition == "query": payload goes into this param's value.
	QueryParam string `json:"query_param,omitempty"`
	// TaintMulti (M7-2) repeats the payload under the same channel name so
	// apps reading array/multi-value channels (getParameterValues("x")[0 or 1],
	// getHeaders("x") enumerated values, repeated cookies) still see the taint
	// in every slot: query: name=payload&name=payload, header: two lines,
	// cookie: name=payload; name=payload.
	TaintMulti bool `json:"taint_multi,omitempty"`
}

// Payload is one injection variant.
type Payload struct {
	ID          string   `json:"id"`                     // e.g. "cwe78-shell-id"
	Value       string   `json:"value"`                  // injected raw
	Notes       []string `json:"notes,omitempty"`        // why this variant
	Expect      string   `json:"expect"`                 // optional hint: "sink","response-diff","egress","time"
	TimeoutMS   int      `json:"timeout_ms,omitempty"`   // per-request timeout
	RepeatCount int      `json:"repeat_count,omitempty"` // retries of the same variant (default 1)
	// Encode optionally percent-encodes the value before injection ("url").
	// The daemon applies url.QueryEscape at non-query injection points (body
	// templates, header/cookie values) — channels whose character set is
	// restricted (RFC 6265 cookie-octet) and apps that decode on arrival.
	// M6-4 addition; the query position is always escaped by appendQuery.
	Encode string `json:"encode,omitempty"`
}

// ProbeSpec is the instrumentation contract.
type ProbeSpec struct {
	// AgentSHA256 pins the agent jar (the daemon refuses mismatched jars).
	AgentSHA256 string `json:"agent_sha256"`
	// AgentPathOnHost is where the daemon finds the agent jar.
	AgentPathOnHost string `json:"agent_path_on_host"`
	// AgentPathInContainer is where the jar is mounted (default /opt/verifier-agent.jar).
	AgentPathInContainer string `json:"agent_path_in_container,omitempty"`
	// AgentBootPathOnHost is the bootstrap helper jar (verifier-boot.jar). The
	// agent resolves it next to its own jar, so the daemon mounts it at
	// <dir(AgentPathInContainer)>/verifier-boot.jar.
	AgentBootPathOnHost string `json:"agent_boot_path_on_host,omitempty"`
	// SinksTsvPathOnHost is the rule-derived sink manifest (verifier-sinks.tsv).
	// It is NOT embedded in the agent jar (JDK8 launchers abort -javaagent when
	// the jar carries a large extra entry); the daemon mounts it read-only and
	// points the agent at it via -Dartex.sinks.tsv.
	SinksTsvPathOnHost string `json:"sinks_tsv_path_on_host,omitempty"`
	// SinksTsvPathInContainer is where the manifest is mounted
	// (default /opt/verifier-sinks.tsv).
	SinksTsvPathInContainer string `json:"sinks_tsv_path_in_container,omitempty"`
	// Opts are appended after the jar path, e.g. "token_header=X-Verifier-Token".
	Opts string `json:"opts,omitempty"`
}

// EgressSpec defines outbound isolation for the app container.
type EgressSpec struct {
	// Mode: "none" (default; bridge network, outbound dropped+recorded by
	// the egress sink), "loopback-only" (reserved, M1).
	Mode string `json:"mode,omitempty"`
	// SinkPort is the sidecar egress-sink port (container-side). Default 9394.
	SinkPort int `json:"sink_port,omitempty"`
	// Allow is an allowlist of "host:port" the sink forwards to. Empty = deny all.
	Allow []string `json:"allow,omitempty"`
}

// Budget bounds a single run.
type Budget struct {
	TimeoutNS  time.Duration `json:"timeout_ns"`   // hard run timeout
	MemoryMB   int64         `json:"memory_mb"`    // container memory limit
	CPUs       float64       `json:"cpus"`         // container CPU limit
	MaxReplays int           `json:"max_replays"`  // total request cap
	MaxTraceKB int64         `json:"max_trace_kb"` // probe trace cap per run
}

// SourceRef records where the target app code came from (provenance).
type SourceRef struct {
	Kind      string `json:"kind"` // "path" | "git" | "none"
	LocalPath string `json:"local_path,omitempty"`
	RemoteURL string `json:"remote_url,omitempty"`
	CommitSHA string `json:"commit_sha,omitempty"`
}

// ---------------------------------------------------------------- result ----

// RunResult is the daemon's raw evidence payload returned to ARTEX.
type RunResult struct {
	RunID       string           `json:"run_id"`
	Status      string           `json:"status"` // "completed" | "failed" | "blocked"
	Error       string           `json:"error,omitempty"`
	ContainerID string           `json:"container_id,omitempty"`
	ImageDigest string           `json:"image_digest,omitempty"`
	CommandHash string           `json:"command_hash,omitempty"` // sha256 of the executed plan
	Traces      []ProbeTrace     `json:"traces,omitempty"`
	Responses   []ResponseRecord `json:"responses,omitempty"`
	Egress      []EgressRecord   `json:"egress,omitempty"`
	LogTail     string           `json:"log_tail,omitempty"` // app log tail (bounded)
	StartedAt   time.Time        `json:"started_at"`
	EndedAt     time.Time        `json:"ended_at"`
}

// ProbeTrace is one sink hit recorded by the agent.
type ProbeTrace struct {
	TS       int64    `json:"ts_ms"`
	Thread   string   `json:"thread"`
	Sink     string   `json:"sink"`            // e.g. "UNIXProcess.forkAndExec"
	Params   []string `json:"params"`          // raw sink params (bounded)
	HasToken bool     `json:"has_token"`       // one of Params contains the run token
	Stack    []string `json:"stack,omitempty"` // top frames (bounded)
	Language string   `json:"language"`        // "java"
}

// ResponseRecord captures one replay request/response pair.
type ResponseRecord struct {
	PayloadID  string `json:"payload_id,omitempty"` // "" for baseline
	Request    string `json:"request"`              // method path headers(redacted) body-hash
	Status     int    `json:"status"`
	BodyHash   string `json:"body_hash"`
	BodyLen    int    `json:"body_len"`
	BodyPrefix string `json:"body_prefix,omitempty"` // first 512 bytes
	// TokenEcho (M7-4) is true when the response body contains the run token.
	// Evidence only — verdict rules are unchanged unless auto_appeal is on.
	TokenEcho bool   `json:"token_echo,omitempty"`
	LatencyMS int64  `json:"latency_ms"`
	Err       string `json:"err,omitempty"`
}

// EgressRecord is a denied/observed outbound attempt logged by the sink.
type EgressRecord struct {
	TS     int64  `json:"ts_ms"`
	From   string `json:"from"`   // container IP:port
	Target string `json:"target"` // host:port attempted
	Action string `json:"action"` // "denied" | "allowed"
}

// ---------------------------------------------------------------- control api ----

// HealthResponse of GET /v1/health.
type HealthResponse struct {
	ProtocolVersion int      `json:"protocol_version"`
	DockerOK        bool     `json:"docker_ok"`
	DockerVersion   string   `json:"docker_version,omitempty"`
	Allowlist       []string `json:"allowlist"` // image names allowed
	Version         string   `json:"version"`
}
