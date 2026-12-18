package adapters

import "fmt"

// ExitCode evaluates exit-code/v1. It does not count tests or read a report.
func ExitCode(req Request) Result {
	return Result{
		Detail:  fmt.Sprintf("termination %s, exit code %d", req.Termination, req.ExitCode),
		Reasons: processReasons(req),
	}
}
