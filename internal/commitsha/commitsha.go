// Package commitsha recognizes Git commit and tree object ids.
// GitHub repositories use 40-character SHA-1 ids. SHA-256 Git uses 64.
package commitsha

import "regexp"

var re = regexp.MustCompile(`^[0-9a-f]{40}$|^[0-9a-f]{64}$`)

// Valid reports whether s is 40 or 64 lowercase hex characters.
func Valid(s string) bool { return re.MatchString(s) }

// Algorithm is "sha1" for a 40-character id and "sha256" for a 64-character id.
func Algorithm(s string) (string, bool) {
	if !Valid(s) {
		return "", false
	}
	if len(s) == 40 {
		return "sha1", true
	}
	return "sha256", true
}
