package engines

import (
	"regexp"
	"strings"
	"testing"
)

func TestSanitizeRegexFragment(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "literal parens reinterpreted",
			raw:  "FileResponse|open(|File(|sendfile",
			want: `FileResponse|open\(|File\(|sendfile`,
		},
		{
			name: "unclosed bracket escaped",
			raw:  "request.args[",
			want: `request\.args\[`,
		},
		{
			name: "valid regex kept verbatim",
			raw:  `exec\(`,
			want: `exec\(`,
		},
		{
			name: "simple alternation kept",
			raw:  "a|b|c",
			want: "a|b|c",
		},
		{
			name: "empty input",
			raw:  "  ",
			want: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := sanitizeRegexFragment(tc.raw)
			if got != tc.want {
				t.Fatalf("sanitizeRegexFragment(%q) = %q, want %q", tc.raw, got, tc.want)
			}
			if got != "" {
				if _, err := regexp.Compile(got); err != nil {
					t.Fatalf("sanitizeRegexFragment(%q) = %q is still not a valid regex: %v", tc.raw, got, err)
				}
			}
		})
	}
}

func TestJoernNameRegexSanitizesInvalidFragments(t *testing.T) {
	patterns := []Pattern{
		{Name: "file sinks", Pattern: "FileResponse|open(|File(|sendfile", Match: MatchRegex},
		{Name: "sql sinks", Pattern: "cursor.execute|cursor.executemany|raw(|executemany", Match: MatchRegex},
		{Name: "valid", Pattern: `exec\(`, Match: MatchRegex},
	}
	got, err := joernNameRegex(patterns)
	if err != nil {
		t.Fatalf("joernNameRegex failed: %v", err)
	}
	if !strings.HasPrefix(got, "(?i).*") || !strings.HasSuffix(got, ").*") {
		t.Fatalf("joernNameRegex wrapper shape wrong: %q", got)
	}
	// The composed regex must itself compile (Java consumers compile it too).
	if _, err := regexp.Compile(got); err != nil {
		t.Fatalf("composed joern regex does not compile: %v\n%q", err, got)
	}
	// Literal matches still work after quoting.
	if !regexp.MustCompile(got).MatchString("FileResponse") {
		t.Fatalf("composed regex lost the FileResponse branch: %q", got)
	}
	if !regexp.MustCompile(got).MatchString("raw(") {
		t.Fatalf("composed regex lost the literal raw( branch: %q", got)
	}
	if !regexp.MustCompile(got).MatchString("cursor.executemany") {
		t.Fatalf("composed regex lost the cursor.executemany branch: %q", got)
	}
}

func TestJoernNameRegexSkipsFullyBrokenPatterns(t *testing.T) {
	patterns := []Pattern{
		{Name: "broken", Pattern: "(((", Match: MatchRegex},
		{Name: "ok", Pattern: "sendfile", Match: MatchMethodCall},
	}
	got, err := joernNameRegex(patterns)
	if err != nil {
		t.Fatalf("joernNameRegex failed: %v", err)
	}
	if !strings.Contains(got, "sendfile") {
		t.Fatalf("expected the method-call branch to survive, got %q", got)
	}
}
