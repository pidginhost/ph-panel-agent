package docs

import (
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var canonicalNosecAnnotation = regexp.MustCompile(
	`^//[ \t]*#nosec[ \t]+G[0-9]{3}(?:(?:[ \t]+|,[ \t]*)G[0-9]{3})*[ \t]+--[ \t]+\S.*$`,
)

// A gosec suppression is a claim that a finding is safe. AGENTS.md requires
// that claim to be written down next to the code, in the form
// `// #nosec GNNN -- <reason>`, so a reviewer can check it without
// reconstructing the argument. An unexplained suppression is indistinguishable
// from one added to make the pipeline green.
func TestNosecAnnotationsAreCanonical(t *testing.T) {
	root := repoRoot(t)

	var invalid []string
	require.NoError(t, filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipHygieneDir(rel) {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		src, err := os.ReadFile(path) // #nosec G304 -- walking this repo's own tree
		if err != nil {
			return err
		}
		lines, err := invalidNosecAnnotationLines(path, src)
		if err != nil {
			return err
		}
		for _, line := range lines {
			invalid = append(invalid, fmt.Sprintf("%s:%d", filepath.ToSlash(rel), line))
		}
		return nil
	}))

	assert.Empty(t, invalid, "non-canonical gosec suppression; expected `// #nosec GNNN -- <reason>`; see AGENTS.md")
}

func invalidNosecAnnotationLines(filename string, src []byte) ([]int, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, parser.ParseComments)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", filename, err)
	}

	var invalid []int
	for _, group := range file.Comments {
		for _, comment := range group.List {
			lineOffset, isDirective := nosecDirectiveLine(comment.Text)
			if !isDirective {
				continue
			}
			if canonicalNosecAnnotation.MatchString(comment.Text) {
				continue
			}
			invalid = append(invalid, fset.Position(comment.Pos()).Line+lineOffset)
		}
	}
	return invalid, nil
}

func nosecDirectiveLine(comment string) (int, bool) {
	if strings.HasPrefix(comment, "//") {
		body := strings.TrimSpace(strings.TrimPrefix(comment, "//"))
		return 0, strings.HasPrefix(body, "#nosec") || isGosecDisableDirective(comment)
	}

	if !strings.HasPrefix(comment, "/*") {
		return 0, false
	}
	body := strings.TrimSuffix(strings.TrimPrefix(comment, "/*"), "*/")
	for i, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "*"))
		if strings.HasPrefix(line, "#nosec") {
			return i, true
		}
	}
	return 0, false
}

func isGosecDisableDirective(comment string) bool {
	const prefix = "//gosec:disable"
	after, ok := strings.CutPrefix(comment, prefix)
	return ok && (after == "" || after[0] == ' ')
}

func TestInvalidNosecAnnotationLines(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want []int
	}{
		{
			name: "single rule with reason",
			src:  "package example\n\nfunc f() { _ = 1 } // #nosec G304 -- test-controlled path\n",
		},
		{
			name: "multiple rules with reason",
			src:  "package example\n\nfunc f() { _ = 1 } // #nosec G302 G306 -- public web content\n",
		},
		{
			name: "comma separated rules with reason",
			src:  "package example\n\nfunc f() { _ = 1 } // #nosec G204,G702 -- fixed command and arguments\n",
		},
		{
			name: "naked suppression",
			src:  "package example\n\nfunc f() { _ = 1 } // #nosec\n",
			want: []int{3},
		},
		{
			name: "reason without rule",
			src:  "package example\n\nfunc f() { _ = 1 } // #nosec -- test-controlled path\n",
			want: []int{3},
		},
		{
			name: "rule without reason",
			src:  "package example\n\nfunc f() { _ = 1 } // #nosec G304\n",
			want: []int{3},
		},
		{
			name: "empty reason",
			src:  "package example\n\nfunc f() { _ = 1 } // #nosec G304 --   \n",
			want: []int{3},
		},
		{
			name: "malformed rule identifier",
			src:  "package example\n\nfunc f() { _ = 1 } // #nosec G30 -- test-controlled path\n",
			want: []int{3},
		},
		{
			name: "alternative gosec directive",
			src:  "package example\n\nfunc f() { _ = 1 } //gosec:disable G304 -- test-controlled path\n",
			want: []int{3},
		},
		{
			name: "alternative directive prefix in prose",
			src:  "package example\n\n//gosec:disablement is not a scanner directive.\nconst value = 1\n",
		},
		{
			name: "block suppression",
			src:  "package example\n\nfunc f() { _ = 1 } /* #nosec G304 -- test-controlled path */\n",
			want: []int{3},
		},
		{
			name: "marker in string literal",
			src:  "package example\n\nconst message = \"#nosec without a reason\"\n",
		},
		{
			name: "marker mentioned in prose",
			src:  "package example\n\n// Use the #nosec marker only for reviewed findings.\nconst value = 1\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := invalidNosecAnnotationLines("example.go", []byte(tt.src))
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestSkipHygieneDir(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{path: ".git", want: true},
		{path: "gen", want: true},
		{path: "vendor", want: true},
		{path: "bin", want: true},
		{path: "dist", want: true},
		{path: "node_modules", want: true},
		{path: ".gomodcache", want: true},
		{path: "internal/gen", want: false},
		{path: "internal/dist", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			assert.Equal(t, tt.want, skipHygieneDir(tt.path))
		})
	}
}

// skipHygieneDir keeps the repo-hygiene walks off generated, vendored and
// build-output trees, where the annotations are not ours to fix.
func skipHygieneDir(path string) bool {
	switch filepath.ToSlash(filepath.Clean(path)) {
	case ".git", "gen", "vendor", "bin", "dist", "node_modules", ".gomodcache":
		return true
	}
	return false
}
