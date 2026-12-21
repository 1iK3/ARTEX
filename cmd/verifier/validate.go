package main

import (
	"fmt"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/verifier"
)

func readFile(path string) ([]byte, error) { return os.ReadFile(path) }

// validatePlan enforces the protocol contract before any docker command runs.
// It is pure (no side effects) so it is unit-testable.
func validatePlan(p *verifier.Plan, allow map[string]AllowlistEntry) error {
	if p == nil {
		return fmt.Errorf("plan is nil")
	}
	if p.ProtocolVersion != verifier.ProtocolVersion {
		return fmt.Errorf("protocol_version %d != %d", p.ProtocolVersion, verifier.ProtocolVersion)
	}
	if strings.TrimSpace(p.RunID) == "" || len(p.RunID) > 128 {
		return fmt.Errorf("run_id missing or too long")
	}
	if p.FindingID <= 0 || p.TaskID <= 0 {
		return fmt.Errorf("finding_id/task_id must be positive")
	}
	if !verifier.SupportedCWE(p.CWE) {
		return fmt.Errorf("cwe %q has no payload templates", p.CWE)
	}
	name := strings.ToLower(strings.TrimSpace(p.Image.Name))
	if name == "" {
		return fmt.Errorf("image.name is required")
	}
	entry, ok := allow[name]
	if !ok {
		return fmt.Errorf("%s: image %q not in allowlist", verifier.ErrImageNotAllowed, p.Image.Name)
	}
	if entry.Digest != "" && p.Image.Digest != entry.Digest {
		return fmt.Errorf("%s: image %q digest %q != allowlisted %q", verifier.ErrImageNotAllowed, p.Image.Name, p.Image.Digest, entry.Digest)
	}
	if p.App.Port <= 0 || p.App.Port > 65535 {
		return fmt.Errorf("app.port %d invalid", p.App.Port)
	}
	if len(p.App.Command) == 0 {
		return fmt.Errorf("app.command is required (argv-only)")
	}
	if p.App.ReadyTimeout <= 0 {
		p.App.ReadyTimeout = defaultReadyTimeout
	}
	if p.Budget.TimeoutNS <= 0 {
		p.Budget.TimeoutNS = defaultRunTimeout
	}
	if p.Budget.MemoryMB <= 0 {
		p.Budget.MemoryMB = 2048
	}
	if p.Budget.CPUs <= 0 {
		p.Budget.CPUs = 2
	}
	if p.Budget.MaxReplays <= 0 {
		p.Budget.MaxReplays = 16
	}
	if len(p.Payloads) == 0 || len(p.Payloads) > 8 {
		return fmt.Errorf("payloads must be 1..8 (got %d)", len(p.Payloads))
	}
	if strings.TrimSpace(p.Entry.Method) == "" {
		p.Entry.Method = "GET"
	}
	if strings.TrimSpace(p.Entry.Path) == "" {
		return fmt.Errorf("entry.path is required")
	}
	if p.Egress.SinkPort == 0 {
		p.Egress.SinkPort = defaultSinkPort
	}
	if p.Egress.Mode == "" {
		p.Egress.Mode = "none"
	}
	// AgentSHA256 is optional in M0 (agent built locally next to the daemon);
	// when non-empty the daemon pins the jar digest.
	if p.Probe.AgentPathOnHost == "" {
		return fmt.Errorf("probe.agent_path_on_host is required")
	}
	if p.Probe.AgentPathInContainer == "" {
		p.Probe.AgentPathInContainer = "/opt/verifier-agent.jar"
	}
	if p.Token == "" || len(p.Token) > 64 {
		return fmt.Errorf("token required (<=64 chars)")
	}
	for i := range p.Payloads {
		if p.Payloads[i].ID == "" {
			return fmt.Errorf("payload id required")
		}
		if p.Payloads[i].Value == "" {
			return fmt.Errorf("payload %q value required", p.Payloads[i].ID)
		}
		if p.Payloads[i].RepeatCount <= 0 {
			p.Payloads[i].RepeatCount = 1
		}
	}
	// Reject control characters that would corrupt JSON evidence downstream.
	for _, pl := range p.Payloads {
		if !utf8.ValidString(pl.Value) {
			return fmt.Errorf("payload %q is not valid UTF-8", pl.ID)
		}
	}
	return nil
}

// planCommandHash returns the evidence hash of the plan as actually executed
// (after defaults were applied), so the daemon and ARTEX agree on it.
func planCommandHash(p *verifier.Plan) string {
	return verifier.CommandHash(p)
}
