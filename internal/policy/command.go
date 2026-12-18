package policy

import (
	"regexp"
	"strings"

	"github.com/9uiLe/verlock/internal/reason"
)

// commandSafe is the set of argv bytes left unquoted in the resolved
// command string. Anything else is wrapped in single quotes.
var commandSafe = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

// CanonicalCommand joins argv into the string stored in the policy digest
// and the signed predicate. There is no shell expansion.
func CanonicalCommand(argv []string) (string, error) {
	if len(argv) == 0 || len(argv) > 32 {
		return "", reason.E(reason.PolicyInvalid, "command must contain 1 to 32 arguments")
	}
	parts := make([]string, len(argv))
	for i, arg := range argv {
		if arg == "" || len(arg) > 4096 || strings.Contains(arg, "\x00") {
			return "", reason.E(reason.PolicyInvalid, "command argument is empty, too long, or contains NUL")
		}
		parts[i] = quoteArg(arg)
	}
	return strings.Join(parts, " "), nil
}

func quoteArg(arg string) string {
	if commandSafe.MatchString(arg) {
		return arg
	}
	return "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
}
