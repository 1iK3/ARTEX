package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// PrescanLimits bounds deterministic source scanning. Zero MaxFiles and
// MaxFileBytes mean "no additional limit"; MaxSitesPerCWE defaults to 2000.
type PrescanLimits struct {
	MaxFiles       int
	MaxFileBytes   int64
	MaxSitesPerCWE int
	IncludeTests   bool
	IncludeVendor  bool
}

// SinkSite is one deterministic registry sink match in the snapshot.
type SinkSite struct {
	Language string `json:"language"`
	CWE      string `json:"cwe"`
	Path     string `json:"path"`
	Symbol   string `json:"symbol"`
	SinkKey  string `json:"sink_key"`
	Line     int    `json:"line"`
	// PatternID is set when the site was emitted by a deterministic pattern
	// check (e.g. prototype-pollution for..in merges) rather than a symbol
	// table hit. Such sites are hypotheses: workers must re-verify them
	// explicitly, they are never treated as confirmed by the pattern alone.
	PatternID string `json:"pattern_id,omitempty"`
	// Receiver is the best-effort receiver expression of the call (e.g.
	// "Class" for Class.forName, "getClass" for getClass().getResourceAsStream).
	// It is empty when the call is not receiver-qualified on the same line. It
	// helps site deep dives rank resource-loading/class-resolution entry points.
	Receiver string `json:"receiver,omitempty"`
}

// SinkKeyFor returns the stable identity of a sink site. Prescan and engine
// findings both use it so the same physical site deduplicates regardless of
// which adapter discovered it.
func SinkKeyFor(language, cwe, path string, line int, symbol string) string {
	sum := sha256.Sum256([]byte(language + "|" + cwe + "|" + path + "|" + strconv.Itoa(line) + "|" + symbol))
	return hex.EncodeToString(sum[:])
}

// PrescanStats records deterministic inventory omissions that coverage and
// reporting should disclose. SkippedSymbols counts unique raw registry
// symbols rejected by the short-symbol filter. TruncatedCWEs and SiteCapCWEs
// use "<language>|<CWE>" keys when symbol or site caps were hit.
type PrescanStats struct {
	SkippedSymbols          int      `json:"skipped_symbols"`
	TruncatedCWEs           []string `json:"truncated_cwes,omitempty"`
	FileLimitReached        bool     `json:"file_limit_reached"`
	SkippedLargeFiles       int      `json:"skipped_large_files"`
	SkippedLongLines        int      `json:"skipped_long_lines"`
	SkippedBinaryOrMinified int      `json:"skipped_binary_or_minified"`
	SiteCapCWEs             []string `json:"site_cap_cwes,omitempty"`
}

// PrescanResult contains sink sites and scan statistics.
type PrescanResult struct {
	Sites []SinkSite   `json:"sites"`
	Stats PrescanStats `json:"stats"`
}

const (
	prescanDefaultMaxSitesPerCWE = 2000
	prescanMaxSymbolsPerCWE      = 200
	prescanMinSymbolLength       = 4
	prescanMaxLineBytes          = 1 << 20
	prescanBinaryProbeBytes      = 8 << 10
	// patternMaxFileBytes caps the second (pattern) pass over a source file.
	// Files beyond this size keep their symbol-table scanning but skip the
	// pattern pass, which is a supplementary heuristic.
	patternMaxFileBytes  = 4 << 20
	patternDefaultWindow = 40
)

var (
	sinkIdentifierPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	// qualifiedSinkPattern matches a full dotted symbol (requests.get,
	// io.open, os.path.join) — precise enough to survive the generic-skip.
	qualifiedSinkPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$`)
	genericSinkNames     = map[string]struct{}{
		"get":     {},
		"set":     {},
		"read":    {},
		"write":   {},
		"open":    {},
		"close":   {},
		"run":     {},
		"find":    {},
		"command": {},
	}
)

type prescanMatcher struct {
	language string
	cwe      string
	regex    *regexp.Regexp
}

// Prescan inventories registry sink matches for planned language/CWE pairs.
// It is best-effort by design: binaries, minified files, oversized files, and
// overlong lines are skipped rather than aborting the whole inventory.
func Prescan(root string, profile Profile, plan Plan, reg Registry, limits PrescanLimits) (PrescanResult, error) {
	result := PrescanResult{
		Sites: []SinkSite{},
		Stats: PrescanStats{
			TruncatedCWEs: []string{},
			SiteCapCWEs:   []string{},
		},
	}

	info, err := os.Stat(root)
	if err != nil {
		return PrescanResult{}, fmt.Errorf("stat source root: %w", err)
	}
	if !info.IsDir() {
		return PrescanResult{}, fmt.Errorf("source root must be a directory: %s", root)
	}

	// profile is intentionally not used to narrow the search: an explicit
	// cfg.Languages may add a registry language that heuristic profiling missed.
	_ = profile

	maxSites := limits.MaxSitesPerCWE
	if maxSites <= 0 {
		maxSites = prescanDefaultMaxSitesPerCWE
	}

	matchers, truncated, skipped, err := buildPrescanMatchers(plan, reg)
	if err != nil {
		return PrescanResult{}, err
	}
	result.Stats.TruncatedCWEs = truncated
	result.Stats.SkippedSymbols = skipped

	patternChecks, err := buildPrescanPatternChecks(plan, reg)
	if err != nil {
		return PrescanResult{}, err
	}

	if len(matchers) == 0 && len(patternChecks) == 0 {
		return result, nil
	}

	byLanguage := make(map[string][]prescanMatcher)
	for _, matcher := range matchers {
		byLanguage[matcher.language] = append(byLanguage[matcher.language], matcher)
	}
	byPatternLanguage := make(map[string][]prescanPatternCheck)
	for language, checks := range patternChecks {
		byPatternLanguage[language] = append([]prescanPatternCheck(nil), checks...)
	}

	seenSites := make(map[string]struct{})
	siteCounts := make(map[string]int)
	siteCapSeen := make(map[string]struct{})
	scannedFiles := 0

	err = walkSourceTree(root, limits.IncludeTests, limits.IncludeVendor, func(path, relSlash string) error {
		language := languageForFile(relSlash)
		// The symbol pass blanks comments and strings; the pattern pass blanks
		// comments only, so quoted guard sentinels ("__proto__") keep working.
		symbolMasker := newSourceMasker(language)
		patternMasker := newCommentOnlySourceMasker(language)
		languageMatchers := byLanguage[language]
		languagePatternChecks := byPatternLanguage[language]
		if len(languageMatchers) == 0 && len(languagePatternChecks) == 0 {
			return nil
		}
		if isMinifiedPath(relSlash) {
			result.Stats.SkippedBinaryOrMinified++
			return nil
		}
		if limits.MaxFiles > 0 && scannedFiles >= limits.MaxFiles {
			result.Stats.FileLimitReached = true
			return filepath.SkipAll
		}
		scannedFiles++

		fileInfo, err := os.Stat(path)
		if err != nil {
			return fmt.Errorf("stat source file %s: %w", relSlash, err)
		}
		if limits.MaxFileBytes > 0 && fileInfo.Size() > limits.MaxFileBytes {
			result.Stats.SkippedLargeFiles++
			return nil
		}
		if len(languageMatchers) > 0 {
			if err := scanSourceFile(path, relSlash, languageMatchers, maxSites, seenSites, siteCounts, siteCapSeen, &result.Sites, &result.Stats, symbolMasker); err != nil {
				return err
			}
		}
		if len(languagePatternChecks) > 0 {
			return scanPatternChecks(path, relSlash, languagePatternChecks, maxSites, seenSites, siteCounts, siteCapSeen, &result.Sites, patternMasker)
		}
		return nil
	})
	if err != nil {
		return PrescanResult{}, err
	}

	sort.Slice(result.Sites, func(i, j int) bool {
		left, right := result.Sites[i], result.Sites[j]
		if left.Path != right.Path {
			return left.Path < right.Path
		}
		if left.Line != right.Line {
			return left.Line < right.Line
		}
		if left.CWE != right.CWE {
			return left.CWE < right.CWE
		}
		if left.Symbol != right.Symbol {
			return left.Symbol < right.Symbol
		}
		return left.Language < right.Language
	})
	sort.Strings(result.Stats.TruncatedCWEs)
	for key := range siteCapSeen {
		result.Stats.SiteCapCWEs = append(result.Stats.SiteCapCWEs, key)
	}
	sort.Strings(result.Stats.SiteCapCWEs)
	return result, nil
}

// PrescanSites is a convenience wrapper for callers that do not need stats.
func PrescanSites(root string, profile Profile, plan Plan, reg Registry, limits PrescanLimits) ([]SinkSite, error) {
	result, err := Prescan(root, profile, plan, reg, limits)
	return result.Sites, err
}

func buildPrescanMatchers(plan Plan, reg Registry) ([]prescanMatcher, []string, int, error) {
	planned := plannedCWEs(plan)

	languages := make([]string, 0, len(planned))
	for language := range planned {
		languages = append(languages, language)
	}
	sort.Strings(languages)

	truncated := make([]string, 0)
	skippedSymbols := make(map[string]struct{})
	var matchers []prescanMatcher

	for _, language := range languages {
		byCWE := make(map[string][]SinkDefinition)
		for _, definition := range reg.SinksFor(language) {
			if !strings.EqualFold(strings.TrimSpace(definition.Kind), "sink") {
				continue
			}
			cwe := strings.ToUpper(strings.TrimSpace(definition.CWEID))
			if cwe == "" || cwe == "*" {
				continue
			}
			byCWE[cwe] = append(byCWE[cwe], definition)
		}

		cwes := make([]string, 0, len(planned[language]))
		for cwe := range planned[language] {
			cwes = append(cwes, cwe)
		}
		sortCWEIDs(cwes)

		for _, cwe := range cwes {
			seenSymbols := make(map[string]struct{})
			symbols := make([]string, 0)
			for _, definition := range byCWE[cwe] {
				symbol, ok := shortSinkSymbol(definition.Symbol)
				if !ok {
					// Generic or too-short short forms (open/get/read...) stay
					// noise-skipped, but a qualified full symbol (requests.get,
					// io.open, os.path.join) is precise enough to keep.
					if full := qualifiedSinkSymbol(definition.Symbol); full != "" {
						symbol, ok = full, true
					} else if pythonBareOpenKept(language, definition.Symbol) {
						// Python builtin open() is a high-signal file-access
						// sink by itself (open("uploads/"+name, "rb") is the
						// canonical CWE-22 entry point), while for other
						// languages a bare "open" is usually a generic object
						// method. Qualified variants (io.open, os.open) are
						// already kept above.
						symbol, ok = definition.Symbol, true
					} else {
						skippedSymbols[definition.Symbol] = struct{}{}
						continue
					}
				}
				if _, exists := seenSymbols[symbol]; exists {
					continue
				}
				seenSymbols[symbol] = struct{}{}
				symbols = append(symbols, symbol)
			}
			if len(symbols) == 0 {
				continue
			}
			if len(symbols) > prescanMaxSymbolsPerCWE {
				symbols = symbols[:prescanMaxSymbolsPerCWE]
				truncated = append(truncated, language+"|"+cwe)
			}

			quoted := make([]string, 0, len(symbols))
			for _, symbol := range symbols {
				quoted = append(quoted, regexp.QuoteMeta(symbol))
			}
			expression := `\b(` + strings.Join(quoted, "|") + `)\b`
			compiled, err := regexp.Compile(expression)
			if err != nil {
				return nil, nil, 0, fmt.Errorf("compile sink matcher for %s %s: %w", language, cwe, err)
			}
			matchers = append(matchers, prescanMatcher{language: language, cwe: cwe, regex: compiled})
		}
	}
	return matchers, truncated, len(skippedSymbols), nil
}

// isDeclarationLine reports whether a (masked) source line is a declaration
// or import rather than an executable statement. Import/from/using/package/
// #include lines name symbols without calling them, so they must not produce
// sink sites. A dynamic JS import("...") is a call and starts with "import(",
// which does not match these prefixes.
func isDeclarationLine(line string) bool {
	trimmed := strings.TrimLeft(line, " \t")
	for _, prefix := range []string{"import ", "import\t", "from ", "from\t", "using ", "using\t", "package ", "package\t", "#include"} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

// pythonBareOpenKept reports whether a generic short symbol is worth keeping
// for Python. Builtin open() is a high-signal file-access sink in Python
// (open("uploads/" + name, "rb") is the canonical CWE-22 entry point), whereas
// for other languages a bare "open" is usually a generic object method.
func pythonBareOpenKept(language, symbol string) bool {
	return strings.EqualFold(language, Python) && strings.EqualFold(strings.TrimSpace(symbol), "open")
}

func shortSinkSymbol(raw string) (string, bool) {
	candidate := strings.TrimSpace(raw)
	if idx := strings.LastIndexByte(candidate, '.'); idx >= 0 {
		candidate = candidate[idx+1:]
	}
	if idx := strings.IndexByte(candidate, '('); idx >= 0 {
		candidate = candidate[:idx]
	}
	if idx := strings.LastIndex(candidate, "::"); idx >= 0 {
		candidate = candidate[idx+2:]
	}
	candidate = strings.TrimSpace(candidate)
	if !sinkIdentifierPattern.MatchString(candidate) {
		return "", false
	}
	if len(candidate) < prescanMinSymbolLength {
		return "", false
	}
	if _, generic := genericSinkNames[strings.ToLower(candidate)]; generic {
		return "", false
	}
	return candidate, true
}

// qualifiedSinkSymbol returns the full dotted symbol when the short form is
// generic or too short to match usefully (open/get/read...). Qualified symbols
// (requests.get, io.open, std.fs.File.open) stay precise, so they can remain
// discoverable, while bare generic names are still skipped as noise. It
// returns "" when the symbol carries no qualified prefix.
func qualifiedSinkSymbol(raw string) string {
	candidate := strings.TrimSpace(raw)
	if idx := strings.IndexByte(candidate, '('); idx >= 0 {
		candidate = candidate[:idx]
	}
	candidate = strings.ReplaceAll(candidate, "::", ".")
	candidate = strings.TrimSpace(candidate)
	if !qualifiedSinkPattern.MatchString(candidate) {
		return ""
	}
	return candidate
}

func isMinifiedPath(relSlash string) bool {
	base := strings.ToLower(filepath.Base(relSlash))
	return strings.Contains(base, ".min.") ||
		strings.HasSuffix(base, "-min.js") ||
		strings.HasSuffix(base, ".bundle.js") ||
		strings.HasSuffix(base, ".bundle.ts")
}

func scanSourceFile(path, relSlash string, matchers []prescanMatcher, maxSites int, seenSites map[string]struct{}, siteCounts map[string]int, siteCapSeen map[string]struct{}, sites *[]SinkSite, stats *PrescanStats, masker *sourceMasker) error {
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open source file %s: %w", relSlash, err)
	}
	defer file.Close()

	reader := bufio.NewReaderSize(file, prescanMaxLineBytes)
	head, err := reader.Peek(prescanBinaryProbeBytes)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
		return fmt.Errorf("read source file %s: %w", relSlash, err)
	}
	if bytes.IndexByte(head, 0) >= 0 {
		stats.SkippedBinaryOrMinified++
		return nil
	}

	lineNumber := 0
	for {
		fragment, readErr := reader.ReadSlice('\n')
		if len(fragment) == 0 && errors.Is(readErr, io.EOF) {
			break
		}
		if errors.Is(readErr, bufio.ErrBufferFull) {
			// Consume the remainder of the overlong line without buffering it.
			stats.SkippedLongLines++
			lineNumber++
			for errors.Is(readErr, bufio.ErrBufferFull) {
				_, readErr = reader.ReadSlice('\n')
			}
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				return fmt.Errorf("scan source file %s: %w", relSlash, readErr)
			}
			if errors.Is(readErr, io.EOF) {
				break
			}
			continue
		}
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return fmt.Errorf("scan source file %s: %w", relSlash, readErr)
		}

		lineNumber++
		line := fragment
		if len(line) > 0 && line[len(line)-1] == '\n' {
			line = line[:len(line)-1]
		}
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		// Comment and string-literal noise is blanked (offsets preserved) so
		// symbol matches land only on real code.
		maskedLine := masker.mask(string(line))
		// Declaration lines (import/from/using/package/#include) name symbols
		// without calling them; matching them would make every imported sink
		// show up as a planned site.
		if !isDeclarationLine(maskedLine) {
			scanPrescanLine(maskedLine, lineNumber, relSlash, matchers, maxSites, seenSites, siteCounts, siteCapSeen, sites)
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
	}
	return nil
}

func scanPrescanLine(line string, lineNumber int, relSlash string, matchers []prescanMatcher, maxSites int, seenSites map[string]struct{}, siteCounts map[string]int, siteCapSeen map[string]struct{}, sites *[]SinkSite) {
	for _, matcher := range matchers {
		countKey := matcher.language + "|" + matcher.cwe
		if siteCounts[countKey] >= maxSites {
			siteCapSeen[countKey] = struct{}{}
			continue
		}
		matches := matcher.regex.FindAllStringSubmatchIndex(line, -1)
		for _, match := range matches {
			if len(match) < 4 {
				continue
			}
			symbol := line[match[2]:match[3]]
			dedupeKey := matcher.cwe + "\x00" + relSlash + "\x00" + strconv.Itoa(lineNumber) + "\x00" + symbol
			if _, exists := seenSites[dedupeKey]; exists {
				continue
			}
			seenSites[dedupeKey] = struct{}{}
			site := SinkSite{
				Language: matcher.language,
				CWE:      matcher.cwe,
				Path:     relSlash,
				Symbol:   symbol,
				Line:     lineNumber,
				SinkKey:  SinkKeyFor(matcher.language, matcher.cwe, relSlash, lineNumber, symbol),
				Receiver: receiverForLine(line, match[0]),
			}
			*sites = append(*sites, site)
			siteCounts[countKey]++
			if siteCounts[countKey] >= maxSites {
				siteCapSeen[countKey] = struct{}{}
				break
			}
		}
	}
}
