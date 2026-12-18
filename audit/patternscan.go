package audit

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// prescanPatternCheck is a compiled PatternCheck bound to a planned
// (language, CWE) pair. Pattern sites are deterministic hypotheses that
// symbol tables miss; they are marked PatternID on the SinkSite and must be
// explicitly re-verified by workers.
type prescanPatternCheck struct {
	language string
	check    PatternCheck
	window   int
	forInRe  *regexp.Regexp
	// indexReFor compiles the index-access pattern with the $VAR placeholder
	// replaced by the extracted loop variable (regexp-quoted).
	indexReFor func(varName string) (*regexp.Regexp, error)
}

// plannedCWEs returns the normalized language → planned CWE set shared by the
// symbol matchers and the pattern checks so both only run on planned
// directions.
func plannedCWEs(plan Plan) map[string]map[string]struct{} {
	planned := make(map[string]map[string]struct{})
	for rawLanguage, cwes := range plan.PlannedCWEs {
		language := NormalizeLanguage(rawLanguage)
		if language == "" {
			language = strings.ToLower(strings.TrimSpace(rawLanguage))
		}
		if language == "" {
			continue
		}
		if planned[language] == nil {
			planned[language] = make(map[string]struct{})
		}
		for _, rawCWE := range cwes {
			cwe := strings.ToUpper(strings.TrimSpace(rawCWE))
			if cweIDPattern.MatchString(cwe) {
				planned[language][cwe] = struct{}{}
			}
		}
	}
	return planned
}

// buildPrescanPatternChecks compiles the registry pattern checks that apply to
// planned (language, CWE) pairs, grouped by language.
func buildPrescanPatternChecks(plan Plan, reg Registry) (map[string][]prescanPatternCheck, error) {
	planned := plannedCWEs(plan)
	out := make(map[string][]prescanPatternCheck)
	for _, check := range reg.PatternChecks {
		language := NormalizeLanguage(check.Language)
		if language == "" {
			continue
		}
		cwe := strings.ToUpper(strings.TrimSpace(check.CWE))
		if _, ok := planned[language][cwe]; !ok {
			continue
		}
		forInRe, err := regexp.Compile(check.ForInPattern)
		if err != nil {
			return nil, fmt.Errorf("compile pattern check %s for_in_pattern: %w", check.ID, err)
		}
		if !strings.Contains(check.IndexAccessPattern, "$VAR") {
			return nil, fmt.Errorf("pattern check %s index_access_pattern lacks $VAR placeholder", check.ID)
		}
		window := check.WindowLines
		if window <= 0 {
			window = patternDefaultWindow
		}
		pattern := check.IndexAccessPattern
		compiled := prescanPatternCheck{
			language: language,
			check:    check,
			window:   window,
			forInRe:  forInRe,
			indexReFor: func(varName string) (*regexp.Regexp, error) {
				return regexp.Compile(strings.ReplaceAll(pattern, "$VAR", regexp.QuoteMeta(varName)))
			},
		}
		out[language] = append(out[language], compiled)
	}
	for language := range out {
		sort.Slice(out[language], func(i, j int) bool {
			return out[language][i].check.ID < out[language][j].check.ID
		})
	}
	return out, nil
}

// scanPatternChecks runs the compiled pattern checks over one source file and
// appends matching sites. It is a supplementary pass: oversized files are
// skipped rather than buffered, and every emitted site is a hypothesis for the
// worker to verify, never a confirmed finding.
func scanPatternChecks(path, relSlash string, checks []prescanPatternCheck, maxSites int, seenSites map[string]struct{}, siteCounts map[string]int, siteCapSeen map[string]struct{}, sites *[]SinkSite, masker *sourceMasker) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat pattern source file %s: %w", relSlash, err)
	}
	if info.Size() > patternMaxFileBytes {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read pattern source file %s: %w", relSlash, err)
	}
	lines := strings.Split(string(data), "\n")
	masked := make([]string, len(lines))
	for i, line := range lines {
		masked[i] = masker.mask(line)
	}
	for i, line := range masked {
		if strings.TrimSpace(line) == "" {
			continue
		}
		for _, check := range checks {
			match := check.forInRe.FindStringSubmatch(line)
			if match == nil {
				continue
			}
			varName := match[1]
			if varName == "" {
				continue
			}
			indexRe, err := check.indexReFor(varName)
			if err != nil {
				return fmt.Errorf("compile pattern check %s index access: %w", check.check.ID, err)
			}
			countKey := check.language + "|" + check.check.CWE
			if siteCounts[countKey] >= maxSites {
				siteCapSeen[countKey] = struct{}{}
				continue
			}
			access, filter := patternWindowHas(masked, i, check.window, indexRe, check.check.FilterTerms)
			if !access || filter {
				continue
			}
			symbol := "forInMerge"
			dedupeKey := check.check.CWE + "\x00" + relSlash + "\x00" + strconv.Itoa(i+1) + "\x00" + symbol + "\x00" + check.check.ID
			if _, exists := seenSites[dedupeKey]; exists {
				continue
			}
			seenSites[dedupeKey] = struct{}{}
			*sites = append(*sites, SinkSite{
				Language:  check.language,
				CWE:       check.check.CWE,
				Path:      relSlash,
				Symbol:    symbol,
				Line:      i + 1,
				SinkKey:   SinkKeyFor(check.language, check.check.CWE, relSlash, i+1, symbol),
				PatternID: check.check.ID,
			})
			siteCounts[countKey]++
			if siteCounts[countKey] >= maxSites {
				siteCapSeen[countKey] = struct{}{}
			}
		}
	}
	return nil
}

// patternWindowHas scans the trigger line and the following window lines for
// recursive index access (target[<loop var>]) and for filter terms. The
// window stops early at a line starting with '}' (end of the loop body or
// function). A filter term anywhere in the window suppresses the site.
func patternWindowHas(lines []string, trigger, window int, indexRe *regexp.Regexp, filterTerms []string) (access, filter bool) {
	if hasPatternFilterTerm(lines[trigger], filterTerms) {
		filter = true
	}
	lo := trigger + 1
	hi := trigger + 1 + window
	if hi > len(lines) {
		hi = len(lines)
	}
	for j := lo; j < hi; j++ {
		line := lines[j]
		trimmed := strings.TrimLeft(line, " \t")
		if strings.HasPrefix(trimmed, "}") {
			break
		}
		if !filter && hasPatternFilterTerm(line, filterTerms) {
			filter = true
		}
		if !access && indexRe.MatchString(line) {
			access = true
		}
	}
	return access, filter
}

func hasPatternFilterTerm(line string, terms []string) bool {
	lower := strings.ToLower(line)
	for _, term := range terms {
		if strings.Contains(lower, strings.ToLower(term)) {
			return true
		}
	}
	return false
}
