package audit

import "encoding/json"

// SinkDefinition describes a taint source, sink, or sanitizer symbol.
type SinkDefinition struct {
	CWEID       string `json:"cweId"`
	Symbol      string `json:"symbol"`
	Kind        string `json:"kind"`
	Description string `json:"description"`
}

// CWEDefinition describes a CWE and the languages it applies to.
type CWEDefinition struct {
	ID                  string   `json:"id"`
	Name                string   `json:"name"`
	Priority            string   `json:"priority"`
	Channel             string   `json:"channel"`
	Description         string   `json:"description"`
	ApplicableLanguages []string `json:"applicableLanguages"`
}

// OdinRule is a detection rule imported from the Odin rule set.
type OdinRule struct {
	CWE       string   `json:"cwe"`
	Name      string   `json:"name"`
	Severity  string   `json:"severity"`
	Keywords  string   `json:"keywords"`
	TraceHint string   `json:"traceHint"`
	Languages []string `json:"languages"`
	Category  string   `json:"category"`
	// LanguagePatterns maps a language to a human-readable description of the
	// pattern the rule looks for (from Odin's odin-rules.ts). It is exported in
	// audit-registry.json and is preserved here so audit prompts and reports can
	// use it to re-verify pattern-evidence sites.
	LanguagePatterns map[string]string `json:"languagePatterns,omitempty"`
	// SourceFile records which Odin rules file the rule came from
	// (e.g. "rules/cwe-injection.json").
	SourceFile string `json:"sourceFile,omitempty"`
}

// TaintRegistry is a framework taint registry for one language. Frameworks is
// retained as raw JSON because ARTEX currently only needs to pass it through
// to audit agents.
type TaintRegistry struct {
	RegistryName string          `json:"registry_name"`
	Language     string          `json:"language"`
	Frameworks   json.RawMessage `json:"frameworks"`
}

// PatternCheck is a deterministic source-level pattern rule used by prescan to
// emit candidate sink sites that symbol tables miss (e.g. custom deep-merge
// helpers for prototype pollution). Sites produced by a pattern check carry
// PatternID and Source="pattern_evidence" so downstream intents explicitly
// re-verify them instead of trusting the pattern.
type PatternCheck struct {
	ID          string `json:"id"`
	CWE         string `json:"cwe"`
	Name        string `json:"name"`
	Language    string `json:"language"`
	Description string `json:"description"`
	// ForInPattern is a Go regexp whose first capture group extracts the loop
	// variable of a "for (const k in obj)" loop.
	ForInPattern string `json:"for_in_pattern"`
	// IndexAccessPattern is a Go regexp with a literal "$VAR" placeholder that
	// is substituted with the extracted loop variable at scan time.
	IndexAccessPattern string `json:"index_access_pattern"`
	// FilterTerms are substrings that, when present in the trigger or window
	// lines, mean the code guards against the pattern (no site is emitted).
	FilterTerms []string `json:"filter_terms"`
	// WindowLines bounds how many following lines are inspected for the
	// recursive access. Defaults to 40 when zero.
	WindowLines int `json:"window_lines"`
}

// Registry is the embedded audit registry generated from Omni-Audit.
type Registry struct {
	Source        string                      `json:"source"`
	CWE           []CWEDefinition             `json:"cwe"`
	Sinks         map[string][]SinkDefinition `json:"sinks"`
	OdinRules     []OdinRule                  `json:"odin_rules"`
	Taint         map[string][]TaintRegistry  `json:"taint"`
	PatternChecks []PatternCheck              `json:"pattern_checks"`
}
