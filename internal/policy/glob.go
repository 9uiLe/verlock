package policy

import (
	"strings"
	"unicode/utf8"

	"github.com/9uiLe/verlock/internal/reason"
)

// Match reports whether a policy glob matches a repository-relative path.
//
// A leading "/" anchors the pattern at the repository root and is not a
// filesystem absolute path. A pattern with no "/" matches the base name of
// any path, so "*.pbxproj" matches "App/project.pbxproj". Any other pattern
// matches the full relative path. "**" matches zero or more path segments.
// "*" and "?" match inside a single segment.
func Match(pattern, rel string) (bool, error) {
	if err := ValidateGlob(pattern); err != nil {
		return false, err
	}
	if err := validateRel(rel); err != nil {
		return false, err
	}
	anchored := strings.HasPrefix(pattern, "/")
	pat := strings.TrimPrefix(pattern, "/")
	if !anchored && !strings.Contains(pat, "/") {
		return matchSegment(pat, baseName(rel)), nil
	}
	return matchSegments(strings.Split(pat, "/"), strings.Split(rel, "/")), nil
}

// ValidateGlob rejects patterns this verifier will not evaluate.
func ValidateGlob(pattern string) error {
	if pattern == "" || len(pattern) > 256 {
		return errGlob("glob length is invalid")
	}
	if strings.Contains(pattern, "\\") || strings.ContainsAny(pattern, "\x00") {
		return errGlob("glob contains a backslash or NUL")
	}
	p := pattern
	if strings.HasPrefix(p, "/") {
		p = p[1:]
		if p == "" || strings.HasPrefix(p, "/") {
			return errGlob("glob is not a repository-relative pattern")
		}
	}
	if strings.Contains(p, "//") {
		return errGlob("glob contains an empty segment")
	}
	segs := strings.Split(p, "/")
	if len(segs) > 32 {
		return errGlob("glob has too many segments")
	}
	for _, s := range segs {
		if s == "" || s == "." || s == ".." {
			return errGlob("glob contains an illegal segment")
		}
		if strings.Contains(s, "**") && s != "**" {
			return errGlob("** must be its own path segment")
		}
		if len([]rune(s)) > 256 {
			return errGlob("glob segment is too long")
		}
	}
	return nil
}

// ValidRepoPath reports whether p is a relative repository path the
// policy matcher accepts. Absolute paths, empty segments, and ".." are
// rejected.
func ValidRepoPath(p string) error {
	if !utf8.ValidString(p) {
		return reason.E(reason.ChangedFiles, "path is not valid UTF-8")
	}
	if err := validateRel(p); err != nil {
		return reason.Ef(reason.ChangedFiles, "illegal path %q", p)
	}
	return nil
}

func validateRel(p string) error {
	if p == "" || len(p) > 4096 {
		return errGlob("path length is invalid")
	}
	if strings.Contains(p, "\\") || strings.Contains(p, "//") {
		return errGlob("path contains an empty segment or a backslash")
	}
	if strings.HasPrefix(p, "/") {
		return errGlob("path is absolute")
	}
	segs := strings.Split(p, "/")
	if len(segs) > 64 {
		return errGlob("path has too many segments")
	}
	for _, s := range segs {
		if s == "" || s == "." || s == ".." {
			return errGlob("path contains an illegal segment")
		}
		for _, r := range s {
			if r < 0x20 || r == 0x7f {
				return errGlob("path contains a control character")
			}
		}
	}
	return nil
}

func baseName(p string) string {
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

func matchSegments(pat, path []string) bool {
	prev := make([]bool, len(path)+1)
	cur := make([]bool, len(path)+1)
	prev[0] = true
	for i := 1; i <= len(pat); i++ {
		for j := range cur {
			cur[j] = false
		}
		if pat[i-1] == "**" {
			any := false
			for j := 0; j <= len(path); j++ {
				if prev[j] {
					any = true
				}
				cur[j] = any
			}
		} else {
			for j := 1; j <= len(path); j++ {
				if prev[j-1] && matchSegment(pat[i-1], path[j-1]) {
					cur[j] = true
				}
			}
		}
		prev, cur = cur, prev
	}
	return prev[len(path)]
}

func matchSegment(pat, str string) bool {
	p := []rune(pat)
	s := []rune(str)
	prev := make([]bool, len(s)+1)
	cur := make([]bool, len(s)+1)
	prev[0] = true
	for i := 1; i <= len(p); i++ {
		for j := range cur {
			cur[j] = false
		}
		if p[i-1] == '*' {
			any := false
			for j := 0; j <= len(s); j++ {
				if prev[j] {
					any = true
				}
				cur[j] = any
			}
		} else {
			for j := 1; j <= len(s); j++ {
				if prev[j-1] && (p[i-1] == '?' || p[i-1] == s[j-1]) {
					cur[j] = true
				}
			}
		}
		prev, cur = cur, prev
	}
	return prev[len(s)]
}

type globError string

func (e globError) Error() string { return string(e) }

func errGlob(msg string) error { return globError(msg) }
