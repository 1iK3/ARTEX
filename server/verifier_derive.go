package server

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/audit"
	"github.com/Autumn-27/artex/db"
)

// M6-2: best-effort replay-entry derivation from the finding's source file.
// Precedence (see resolveDynamicVerifyEntry): per-finding override > task-level
// config > derived entry > builtin template. Derived entries are only used when
// the user configured neither an override nor a task-level entry, and are
// surfaced in plan notes so the operator can override after review.

var (
	deriveServletRouteRe = regexp.MustCompile(`@WebServlet\((?:\w+\s*=\s*)?["']([^"']+)["']`)
	deriveSpringRouteRe  = regexp.MustCompile(`@(?:Request|Get|Post|Put|Patch|Delete)Mapping\((?:\w+\s*=\s*)?["']([^"']+)["']`)
	deriveCookieNameRe   = regexp.MustCompile(`getName\(\)\s*\.\s*equals\(\s*"([^"]+)"\s*\)|new\s+Cookie\(\s*"([^"]+)"`)
	deriveHeaderNameRe   = regexp.MustCompile(`getHeader\(\s*"([^"]+)"\s*\)|getHeaders\(\s*"([^"]+)"\s*\)|@RequestHeader\(\s*(?:\w+\s*=\s*)?["']([^"']+)["']`)
	deriveParamNameRe    = regexp.MustCompile(`getParameter\(\s*"([^"]+)"\s*\)`)
	deriveParamValuesRe  = regexp.MustCompile(`getParameterValues\(\s*"([^"]+)"\s*\)`)
	// deriveHeaderCandidates are middleware/de-facto headers probed when no
	// explicit source accessor exists and the code shows proxy/IP features
	// (M7-3). The payload lands in the candidate header.
	deriveHeaderCandidates = []string{"X-Forwarded-For", "X-Real-IP", "X-Client-IP"}
	deriveProxyHintRe      = regexp.MustCompile(`X-Forwarded-For|X-Real-IP|X-Client-IP|getRemoteAddr\(|getRemoteHost\(`)
)

// deriveMaxSourceBytes bounds the source file read (256KB, same spirit as the
// prescan large-file cap).
const deriveMaxSourceBytes = 256 << 10

// deriveDynamicVerifyEntry derives a replay entry from the finding's source
// file: route from servlet/Spring route annotations, taint position from the
// dominant source accessor (cookie name via getName().equals / new Cookie,
// header name via getHeader, query param via getParameter), and method from
// doPost/doGet presence. Returns the entry, a human-readable note, and
// ok=false when the source is unavailable or carries no route hint.
func deriveDynamicVerifyEntry(finding *db.DBFinding, cfg *audit.Config) (*audit.DynamicVerifyEntryConfig, string, bool) {
	if finding == nil || finding.CodePath == "" || cfg == nil {
		return nil, "", false
	}
	root := strings.TrimSpace(cfg.LocalPath)
	if root == "" {
		return nil, "", false
	}
	path := filepath.Join(root, filepath.FromSlash(finding.CodePath))
	data, err := os.ReadFile(path)
	if err != nil || len(data) > deriveMaxSourceBytes {
		return nil, "", false
	}
	src := string(data)

	entry := &audit.DynamicVerifyEntryConfig{}
	if m := deriveServletRouteRe.FindStringSubmatch(src); len(m) == 2 {
		entry.Path = m[1]
	} else if m := deriveSpringRouteRe.FindStringSubmatch(src); len(m) == 2 {
		entry.Path = m[1]
	}
	if entry.Path == "" {
		return nil, "", false // no route annotation → fall back to task/builtin
	}
	switch {
	case strings.Contains(src, "doPost("):
		entry.Method = "POST"
	case strings.Contains(src, "doGet("):
		entry.Method = "GET"
	default:
		entry.Method = "POST"
	}

	note := "entry 自动推导"
	if m := deriveCookieNameRe.FindStringSubmatch(src); len(m) > 1 {
		name := m[1]
		if name == "" {
			name = m[2]
		}
		if name != "" {
			entry.TaintPosition = "cookie:" + name
			note += "：cookie 源 " + name
		} else {
			entry.TaintPosition = "query"
			entry.QueryParam = "q"
			note += "：query 源 q（cookie 名未识别）"
		}
	} else if m := deriveHeaderNameRe.FindStringSubmatch(src); len(m) > 1 {
		name := m[1]
		if name == "" {
			name = m[2]
		}
		if name == "" {
			name = m[3]
		}
		if name != "" {
			entry.TaintPosition = "header:" + name
			entry.TaintMulti = strings.HasPrefix(m[0], "getHeaders(")
			note += "：header 源 " + name
			if entry.TaintMulti {
				note += "（多值）"
			}
		} else {
			entry.TaintPosition = "query"
			entry.QueryParam = "q"
			note += "：query 源 q（header 名未识别）"
		}
	} else if m := deriveParamValuesRe.FindStringSubmatch(src); len(m) == 2 {
		entry.TaintPosition = "query"
		entry.QueryParam = m[1]
		entry.TaintMulti = true
		note += "：query 源 " + m[1] + "（多值）"
	} else if m := deriveParamNameRe.FindStringSubmatch(src); len(m) == 2 {
		entry.TaintPosition = "query"
		entry.QueryParam = m[1]
		note += "：query 源 " + m[1]
	} else if deriveProxyHintRe.MatchString(src) {
		// M7-3: middleware/IP features without an explicit accessor — probe
		// the de-facto forwarded headers so trust-bound sinks get a chance.
		entry.TaintPosition = "header:" + deriveHeaderCandidates[0]
		note += "：header 候选 " + deriveHeaderCandidates[0] + "（proxy 特征，best-effort）"
	} else {
		entry.TaintPosition = "query"
		entry.QueryParam = "q"
		note += "：query 源 q（未识别访问器）"
	}
	note += "（" + entry.Method + " " + entry.Path + "）"
	return entry, note, true
}
