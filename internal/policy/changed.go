package policy

import (
	"bytes"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/9uiLe/verlock/internal/reason"
)

// ParseChangedFiles accepts either a newline list or git diff --name-status
// output, including the NUL-separated -z form. Renames contribute both the
// old and the new path. Deletions contribute the old path.
func ParseChangedFiles(data []byte) ([]string, error) {
	if len(data) > 5<<20 {
		return nil, reason.E(reason.ChangedFiles, "changed-file list exceeds 5MiB")
	}
	var paths []string
	var err error
	if bytes.Contains(data, []byte{0}) {
		paths, err = parseNUL(data)
	} else {
		paths, err = parseLines(data)
	}
	if err != nil {
		return nil, err
	}
	return uniqueValid(paths)
}

func parseNUL(data []byte) ([]string, error) {
	parts := bytes.Split(data, []byte{0})
	if len(parts) > 0 && len(parts[len(parts)-1]) == 0 {
		parts = parts[:len(parts)-1]
	}
	var out []string
	for i := 0; i < len(parts); {
		status := string(parts[i])
		rename, ok := statusKind(status)
		if !ok {
			return nil, reason.Ef(reason.ChangedFiles, "invalid git status %q", clip(status))
		}
		i++
		if rename {
			if i+1 >= len(parts) {
				return nil, reason.E(reason.ChangedFiles, "truncated rename record")
			}
			out = append(out, string(parts[i]), string(parts[i+1]))
			i += 2
			continue
		}
		if i >= len(parts) {
			return nil, reason.E(reason.ChangedFiles, "truncated status record")
		}
		out = append(out, string(parts[i]))
		i++
	}
	return out, nil
}

func parseLines(data []byte) ([]string, error) {
	var out []string
	for _, raw := range bytes.Split(data, []byte{'\n'}) {
		raw = bytes.TrimRight(raw, "\r")
		if len(raw) == 0 || raw[0] == '#' {
			continue
		}
		line := string(raw)
		if strings.Contains(line, "\t") {
			fields := strings.Split(line, "\t")
			rename, ok := statusKind(fields[0])
			if !ok {
				return nil, reason.Ef(reason.ChangedFiles, "invalid git status %q", clip(fields[0]))
			}
			if rename {
				if len(fields) != 3 {
					return nil, reason.E(reason.ChangedFiles, "rename status needs two paths")
				}
				oldPath, err := unquoteGit(fields[1])
				if err != nil {
					return nil, err
				}
				newPath, err := unquoteGit(fields[2])
				if err != nil {
					return nil, err
				}
				out = append(out, oldPath, newPath)
				continue
			}
			if len(fields) != 2 {
				return nil, reason.E(reason.ChangedFiles, "status line needs one path")
			}
			p, err := unquoteGit(fields[1])
			if err != nil {
				return nil, err
			}
			out = append(out, p)
			continue
		}
		if strings.Contains(line, " => ") {
			oldPath, newPath, ok := splitRenameArrow(line)
			if !ok {
				return nil, reason.E(reason.ChangedFiles, "invalid rename line")
			}
			out = append(out, oldPath, newPath)
			continue
		}
		p, err := unquoteGit(line)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func statusKind(s string) (rename bool, ok bool) {
	if s == "" {
		return false, false
	}
	switch s[0] {
	case 'R', 'C':
		for _, c := range s[1:] {
			if c < '0' || c > '9' {
				return false, false
			}
		}
		return true, true
	case 'A', 'M', 'D', 'T', 'U', 'X', 'B':
		return false, len(s) == 1
	default:
		return false, false
	}
}

func splitRenameArrow(s string) (string, string, bool) {
	i := strings.Index(s, " => ")
	if i < 0 {
		return "", "", false
	}
	lb := strings.LastIndex(s[:i], "{")
	rbRel := strings.Index(s[i+4:], "}")
	if lb >= 0 && rbRel >= 0 {
		rb := i + 4 + rbRel
		pre := s[:lb]
		post := s[rb+1:]
		left := s[lb+1 : i]
		right := s[i+4 : rb]
		return pre + left + post, pre + right + post, true
	}
	return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+4:]), true
}

func unquoteGit(s string) (string, error) {
	if !strings.HasPrefix(s, `"`) {
		return s, nil
	}
	if len(s) < 2 || !strings.HasSuffix(s, `"`) {
		return "", reason.E(reason.ChangedFiles, "path quote is not closed")
	}
	body := s[1 : len(s)-1]
	var b strings.Builder
	for i := 0; i < len(body); i++ {
		if body[i] != '\\' {
			b.WriteByte(body[i])
			continue
		}
		if i+1 >= len(body) {
			return "", reason.E(reason.ChangedFiles, "path escape is truncated")
		}
		i++
		switch body[i] {
		case '\\', '"':
			b.WriteByte(body[i])
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case '0', '1', '2', '3', '4', '5', '6', '7':
			if i+2 >= len(body) {
				return "", reason.E(reason.ChangedFiles, "path octal escape is truncated")
			}
			v, err := strconv.ParseUint(body[i:i+3], 8, 8)
			if err != nil {
				return "", reason.E(reason.ChangedFiles, "path octal escape is invalid")
			}
			b.WriteByte(byte(v))
			i += 2
		default:
			return "", reason.E(reason.ChangedFiles, "path escape is invalid")
		}
	}
	return b.String(), nil
}

func uniqueValid(in []string) ([]string, error) {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, p := range in {
		if !utf8.ValidString(p) {
			return nil, reason.E(reason.ChangedFiles, "path is not valid UTF-8")
		}
		if err := validateRel(p); err != nil {
			return nil, reason.Ef(reason.ChangedFiles, "illegal path %q", clip(p))
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out, nil
}

func clip(s string) string {
	if len(s) > 80 {
		return s[:80]
	}
	return s
}
