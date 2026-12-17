package audit

import (
	"regexp"
	"sort"
	"strings"
)

// SitePriority lists sink symbols (lowest few are resource-loading and
// class-resolution entry points) worth a dedicated site deep dive when a batch
// pass leaves them unverified. Mirrors Omni-Audit's SITE_PRIORITY.
var SitePriority = []string{
	"getResourceAsStream",
	"getResource",
	"getResources",
	"openStream",
	"loadClass",
	"Class.forName",
	"openConnection",
	"getMethod",
	"invoke",
}

// receiverChainSuffix matches the maximal receiver chain (identifier segments
// and one-level calls like getClass()) ending at the end of the scanned prefix.
var receiverChainSuffix = regexp.MustCompile(`(?:[A-Za-z_$][A-Za-z0-9_$]*(?:\(\))?)(?:\s*\.\s*(?:[A-Za-z_$][A-Za-z0-9_$]*(?:\(\))?))*$`)

// receiverForLine extracts the receiver expression of a call whose symbol
// match starts at matchStart within line: the identifier chain (or one-level
// call such as getClass()) directly left of the '.' that precedes the match.
// It returns "" when the call is not receiver-qualified on the same line.
func receiverForLine(line string, matchStart int) string {
	if matchStart <= 0 || matchStart > len(line) {
		return ""
	}
	i := matchStart - 1
	for i >= 0 && (line[i] == ' ' || line[i] == '\t') {
		i--
	}
	if i < 0 || line[i] != '.' {
		return ""
	}
	match := receiverChainSuffix.FindString(strings.TrimRight(line[:i], " \t"))
	if match == "" {
		return ""
	}
	// Normalize: drop call parens and whitespace so "Class", "getClass",
	// "ClassLoader.getSystemClassLoader" survive as rankable receivers.
	return strings.ReplaceAll(strings.Join(strings.Fields(match), ""), "()", "")
}

// SiteRank returns the index of the sink symbol in SitePriority, or
// len(SitePriority) when the symbol is not a deep-dive candidate. Matching is
// case-insensitive: exact symbol, receiver.symbol compound (Class.forName),
// then a bare tail match (forName → Class.forName).
func SiteRank(symbol, receiver string) int {
	sym := strings.ToLower(strings.TrimSpace(symbol))
	if sym == "" {
		return len(SitePriority)
	}
	rec := strings.ToLower(strings.TrimSpace(receiver))
	for i, entry := range SitePriority {
		e := strings.ToLower(entry)
		if sym == e || (rec != "" && rec+"."+sym == e) {
			return i
		}
	}
	for i, entry := range SitePriority {
		e := strings.ToLower(entry)
		if idx := strings.LastIndexByte(e, '.'); idx >= 0 && e[idx+1:] == sym {
			return i
		}
	}
	return len(SitePriority)
}

// SiteDeepDiveEligible reports whether a rank is a high-value site rank.
func SiteDeepDiveEligible(rank int) bool {
	return rank >= 0 && rank < len(SitePriority)
}

// RankSites returns sites ordered by (deep-dive rank, path, line, symbol) so
// the highest-value sites come first. Non-candidate symbols sort last.
func RankSites(sites []SinkSite) []SinkSite {
	out := append([]SinkSite(nil), sites...)
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := SiteRank(out[i].Symbol, out[i].Receiver), SiteRank(out[j].Symbol, out[j].Receiver)
		if ri != rj {
			return ri < rj
		}
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		return out[i].Symbol < out[j].Symbol
	})
	return out
}

// DeepDiveSeedHypotheses returns the seed hypotheses (Omni-Audit seed names) a
// site deep dive should start from, by language/CWE/rank. Java deserialization
// sites get the class-chain hypothesis; resource-loading sites (rank <=
// openStream) get the resource-chain hypothesis.
func DeepDiveSeedHypotheses(language, cwe string, rank int) []string {
	if !strings.EqualFold(strings.TrimSpace(language), "java") {
		return nil
	}
	switch strings.ToUpper(strings.TrimSpace(cwe)) {
	case "CWE-502":
		return []string{"seed-java-deser-classchain"}
	}
	if SiteDeepDiveEligible(rank) && rank <= siteRankOpenStream {
		return []string{"seed-java-resource-chain"}
	}
	return nil
}

// siteRankOpenStream is the SitePriority index of openStream; resource-loading
// entry points rank at or below it.
const siteRankOpenStream = 3
