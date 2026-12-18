package audit

import "strings"

// sourceMasker blanks comment and string-literal regions of source lines so
// that deterministic prescan matching never fires on tokens that are not code:
// doc comments mentioning exec, route strings containing "fetch", example
// snippets in comments, etc. Blanking preserves byte offsets, so symbol
// extraction, receiver extraction, and dedupe keys stay valid for the code
// that remains.
//
// Two modes exist:
//   - full mask (symbol-table prescan): comments AND string literals blanked.
//   - comment-only mask (pattern-check prescan): comments blanked, string
//     literals kept, because guards such as key === "__proto__" carry their
//     meaning inside strings.
//
// The masker is lexical and best-effort: multi-line /* ... */ block comments
// are carried between lines (stateful), while Python triple-quoted strings
// spanning lines and Ruby %q()/=begin literals are masked on the same line
// only (documented limitation). Unterminated strings are blanked to end of
// line, matching how a compiler would reject the file anyway.
type sourceMasker struct {
	kind           sourceLanguageKind
	commentOnly    bool
	inBlockComment bool
}

type sourceLanguageKind uint8

const (
	sourceLangNone sourceLanguageKind = iota
	// sourceLangCStyle: // line comments, /* */ block comments, '...' and
	// "..." strings, and `...` template/raw literals.
	sourceLangCStyle
	// sourceLangHash: # line comments, '...' and "..." strings, and
	// same-line ''' / """ triple-quoted strings.
	sourceLangHash
)

// sourceKindForLanguage maps a registry language to its lexical comment/string
// dialect. Unknown languages pass through unmasked.
func sourceKindForLanguage(language string) sourceLanguageKind {
	switch strings.ToLower(language) {
	case "java", "javascript", "typescript", "go", "c", "cpp", "c++", "csharp", "cs", "kotlin", "rust", "swift", "scala", "groovy", "dart", "php":
		return sourceLangCStyle
	case "python", "ruby":
		return sourceLangHash
	default:
		return sourceLangNone
	}
}

// newSourceMasker returns a full masker (comments and strings blanked).
func newSourceMasker(language string) *sourceMasker {
	return &sourceMasker{kind: sourceKindForLanguage(language)}
}

// newCommentOnlySourceMasker returns a masker that blanks comments but keeps
// string literals intact (guards compare against quoted sentinels).
func newCommentOnlySourceMasker(language string) *sourceMasker {
	return &sourceMasker{kind: sourceKindForLanguage(language), commentOnly: true}
}

// mask blanks comment and (unless comment-only) string-literal regions of one
// source line, preserving byte offsets. Block-comment state carries across
// calls; call it once per line in file order.
func (m *sourceMasker) mask(line string) string {
	if m.kind == sourceLangNone {
		return line
	}
	b := []byte(line)
	i := 0
	for i < len(b) {
		if m.inBlockComment {
			end := bytesIndex(b, i, "*/")
			if end < 0 {
				// The comment continues past this line: blank to end of line
				// and keep the open state for the next line.
				blankRange(b, i, len(b))
				return string(b)
			}
			blankRange(b, i, end+2)
			i = end + 2
			m.inBlockComment = false
			continue
		}
		c := b[i]
		switch {
		case m.kind == sourceLangCStyle && c == '/' && i+1 < len(b) && b[i+1] == '/':
			blankRange(b, i, len(b))
			return string(b)
		case m.kind == sourceLangCStyle && c == '/' && i+1 < len(b) && b[i+1] == '*':
			m.inBlockComment = true
			blankRange(b, i, i+2)
			i += 2
		case m.kind == sourceLangHash && c == '#':
			blankRange(b, i, len(b))
			return string(b)
		case c == '"' || c == '\'':
			quote := c
			var end int
			if m.kind == sourceLangHash && i+2 < len(b) && b[i+1] == quote && b[i+2] == quote {
				if closer := bytesIndex(b, i+3, string([]byte{quote, quote, quote})); closer >= 0 {
					end = closer + 3
				} else {
					end = len(b)
				}
			} else {
				end = stringEnd(b, i, quote)
			}
			if !m.commentOnly {
				blankRange(b, i, end)
			}
			i = end
		case m.kind == sourceLangCStyle && c == '`':
			end := stringEnd(b, i, '`')
			if !m.commentOnly {
				blankRange(b, i, end)
			}
			i = end
		default:
			i++
		}
	}
	return string(b)
}

// stringEnd returns the index just past the closing quote of the literal that
// starts at from, or len(b) when the literal is unterminated.
func stringEnd(b []byte, from int, quote byte) int {
	j := from + 1
	for j < len(b) {
		if b[j] == '\\' {
			j += 2
			continue
		}
		if b[j] == quote {
			return j + 1
		}
		j++
	}
	if j > len(b) {
		j = len(b)
	}
	return j
}

// bytesIndex returns the byte offset of sub within b starting at from, or -1.
func bytesIndex(b []byte, from int, sub string) int {
	if from < 0 {
		from = 0
	}
	if from > len(b) {
		return -1
	}
	idx := strings.Index(string(b[from:]), sub)
	if idx < 0 {
		return -1
	}
	return from + idx
}

// blankRange overwrites b[from:to] with spaces, preserving \n and \r bytes.
func blankRange(b []byte, from, to int) {
	if from < 0 {
		from = 0
	}
	if to > len(b) {
		to = len(b)
	}
	for i := from; i < to; i++ {
		if b[i] != '\n' && b[i] != '\r' {
			b[i] = ' '
		}
	}
}
