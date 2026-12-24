package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

// AllowlistEntry pins a base image the daemon may run containers from.
type AllowlistEntry struct {
	Name   string `json:"name"`
	Digest string `json:"digest,omitempty"` // sha256:... — plan digest must equal this when set
}

// Config is the daemon configuration file.
type Config struct {
	Version     int              `json:"version"` // config schema version, currently 1
	Allowlist   []AllowlistEntry `json:"allowlist"`
	OutDir      string           `json:"out_dir"`      // host dir for per-run evidence (traces/logs)
	SinkPort    int              `json:"sink_port"`    // host egress-sink listener port (default 9394)
	RequireRoot bool             `json:"require_root"` // refuse to run without uid 0 (default true)
	// MaxParallel bounds concurrent verification runs (M7-1, default 4). Each
	// run gets its own bridge network and egress-sink port (base+SinkPort+i).
	MaxParallel int `json:"max_parallel"`
}

func defaultConfig() Config {
	return Config{Version: 1, SinkPort: 9394, RequireRoot: true, OutDir: "/var/lib/artex-verifier", MaxParallel: 4}
}

func loadConfig(path string) (Config, error) {
	cfg := defaultConfig()
	if path == "" {
		return cfg, nil
	}
	b, err := readFile(path)
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return cfg, fmt.Errorf("parse verifier config: %w", err)
	}
	if cfg.Version != 1 {
		return cfg, fmt.Errorf("unsupported verifier config version %d", cfg.Version)
	}
	if cfg.SinkPort == 0 {
		cfg.SinkPort = 9394
	}
	if cfg.OutDir == "" {
		cfg.OutDir = "/var/lib/artex-verifier"
	}
	if cfg.MaxParallel <= 0 {
		cfg.MaxParallel = 4
	}
	return cfg, nil
}

// allowlistIndex maps image name → entry.
func (c Config) allowlistIndex() map[string]AllowlistEntry {
	m := make(map[string]AllowlistEntry, len(c.Allowlist))
	for _, e := range c.Allowlist {
		m[strings.ToLower(e.Name)] = e
	}
	return m
}
