// Package adapters re-evaluates signed reports. Pass/fail flags from the
// signing machine are ignored; only termination, exit code, and report
// bytes are inputs.
package adapters

import "github.com/9uiLe/verlock/internal/reason"

const (
	TermNormal       = "normal"
	TermTimeout      = "timeout"
	TermSignal       = "signal"
	TermStartFailure = "start-failure"
)

// Sample is an untrusted excerpt from a report. Renderers must escape it.
type Sample struct {
	Name    string `json:"name"`
	Message string `json:"message,omitempty"`
}

// Request is one check observation plus the thresholds from the verifier's policy.
type Request struct {
	CheckID       string
	Termination   string
	ExitCode      int
	WantExit      int
	MinExecuted   int
	MaxFailed     int
	MaxErrors     int
	MaxSkipped    *int
	MaxViolations int
	Report        []byte
}

// Result is the adapter's independent judgment.
type Result struct {
	Detail  string
	Samples []Sample
	Reasons []reason.Reason
}

// ValidTermination reports whether the signed termination and exit code are
// a combination this verifier understands.
func ValidTermination(term string, code int) bool {
	switch term {
	case TermNormal:
		return code >= 0 && code <= 255
	case TermSignal:
		return code >= 1 && code <= 127
	case TermTimeout, TermStartFailure:
		return code == -1
	default:
		return false
	}
}

func processReasons(req Request) []reason.Reason {
	if req.Termination != TermNormal {
		return []reason.Reason{reason.RC(reason.Termination, req.CheckID,
			"termination "+req.Termination+", want normal")}
	}
	if req.ExitCode != req.WantExit {
		return []reason.Reason{reason.RC(reason.ExitCode, req.CheckID,
			formatExit(req.ExitCode, req.WantExit))}
	}
	return nil
}

func formatExit(got, want int) string {
	return "exit code " + itoa(got) + ", want " + itoa(want)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [16]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func clip(s string) string {
	var b []rune
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			r = ' '
		}
		b = append(b, r)
		if len(b) == 180 {
			b = append(b, '.', '.', '.')
			break
		}
	}
	return string(b)
}
