// Package report renders a verification report for humans, GitHub job
// summaries, and machines. Untrusted report excerpts are escaped.
package report

import (
	"encoding/json"
	"strings"

	"github.com/9uiLe/verlock/internal/attest"
)

// EscapeUntrusted renders s inside a Markdown code span after neutralizing
// HTML and characters that would break out of the span or a table cell.
func EscapeUntrusted(s string) string {
	var b strings.Builder
	b.WriteByte('`')
	for _, r := range s {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '`', '|':
			b.WriteByte('\'')
		case '\n', '\r', '\t':
			b.WriteByte(' ')
		case ']':
			b.WriteRune(r)
		default:
			if r < 0x20 || r == 0x7f {
				b.WriteByte(' ')
				continue
			}
			b.WriteRune(r)
		}
	}
	b.WriteByte('`')
	out := b.String()
	return strings.ReplaceAll(out, "](", "] (")
}

// JSON renders the machine-readable report for one verdict.
func JSON(v attest.Verdict) ([]byte, error) {
	return jsonReport(reportOf(v))
}

func jsonReport(rep *attest.Report) ([]byte, error) {
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Text renders a plain-text summary. Every verdict has its own method so
// a new outcome cannot reuse a pass line by accident.
func Text(v attest.Verdict) string {
	return attest.MatchVerdict(v, textHandler{})
}

type textHandler struct{}

func (textHandler) VerifiedPass(v attest.VerifiedPass) string { return textOf(v.Report()) }
func (textHandler) VerifiedNeedsHumanReview(v attest.VerifiedNeedsHumanReview) string {
	return textOf(v.Report())
}
func (textHandler) FailedVerification(v attest.FailedVerification) string {
	return textOf(v.Report())
}
func (textHandler) OfflineVerified(v attest.OfflineVerified) string { return textOf(v.Report()) }

func textOf(rep *attest.Report) string {
	if rep == nil {
		return "verlock: fail\n"
	}
	var b strings.Builder
	if rep.OK {
		b.WriteString("verlock: pass\n")
	} else {
		b.WriteString("verlock: fail\n")
	}
	b.WriteString(rep.Notice)
	b.WriteString("\n\n")
	if rep.CommitSHA != "" {
		b.WriteString("commit: " + rep.CommitSHA + "\n")
	}
	if rep.BaseSHA != "" {
		b.WriteString("base: " + rep.BaseSHA + "\n")
	}
	if rep.PolicyDigest != "" {
		b.WriteString("policy: " + rep.PolicyDigest + "\n")
	}
	if rep.KeyID != "" {
		b.WriteString("key: " + rep.KeyID + " (" + rep.Algorithm + ")\n")
	}
	b.WriteByte('\n')
	writeHuman(&b, rep)
	if len(rep.Reasons) > 0 {
		b.WriteString("reasons:\n")
		for _, r := range rep.Reasons {
			b.WriteString("  - " + r.Code)
			if r.CheckID != "" {
				b.WriteString("  " + r.CheckID)
			}
			b.WriteString("  " + oneLine(r.Message) + "\n")
		}
		b.WriteByte('\n')
	}
	if len(rep.Checks) > 0 {
		b.WriteString("checks:\n")
		for _, chk := range rep.Checks {
			status := "fail"
			if chk.OK {
				status = "pass"
			}
			b.WriteString("  " + status + "  " + chk.ID + "  " + chk.Adapter + "\n")
			if chk.Detail != "" {
				b.WriteString("        " + oneLine(chk.Detail) + "\n")
			}
			for _, s := range chk.Samples {
				b.WriteString("        excerpt: " + oneLine(s.Name))
				if s.Message != "" {
					b.WriteString(" — " + oneLine(s.Message))
				}
				b.WriteByte('\n')
			}
		}
		b.WriteByte('\n')
	}
	if len(rep.Notes) > 0 {
		b.WriteString("notes:\n")
		for _, n := range rep.Notes {
			b.WriteString("  - " + oneLine(n) + "\n")
		}
	}
	return b.String()
}

// Markdown renders a GitHub-flavored summary. Test names and messages are escaped.
func Markdown(v attest.Verdict) string {
	return attest.MatchVerdict(v, markdownHandler{})
}

type markdownHandler struct{}

func (markdownHandler) VerifiedPass(v attest.VerifiedPass) string {
	return markdownOf(v.Report())
}
func (markdownHandler) VerifiedNeedsHumanReview(v attest.VerifiedNeedsHumanReview) string {
	return markdownOf(v.Report())
}
func (markdownHandler) FailedVerification(v attest.FailedVerification) string {
	return markdownOf(v.Report())
}
func (markdownHandler) OfflineVerified(v attest.OfflineVerified) string {
	return markdownOf(v.Report())
}

func markdownOf(rep *attest.Report) string {
	if rep == nil {
		return "## Verlock: fail\n\n"
	}
	var b strings.Builder
	if rep.OK {
		b.WriteString("## Verlock: pass\n\n")
	} else {
		b.WriteString("## Verlock: fail\n\n")
	}
	b.WriteString(rep.Notice)
	b.WriteString("\n\n")
	if rep.HumanReview.Required {
		b.WriteString("## Human review required\n\n")
		b.WriteString("These changed paths match the policy sensitive-path patterns. Verlock does not treat this as a failed verification. A person should review them.\n\n")
		b.WriteString("| Path | Pattern |\n| --- | --- |\n")
		for _, m := range rep.HumanReview.Matches {
			b.WriteString("| " + EscapeUntrusted(m.Path) + " | " + EscapeUntrusted(m.Pattern) + " |\n")
		}
		b.WriteString("\n")
	} else if rep.HumanReview.Evaluated {
		b.WriteString("Human review: no changed path matched the sensitive-path patterns.\n\n")
	} else {
		b.WriteString("Human review: not evaluated. Changed files were not provided or could not be read.\n\n")
	}
	if len(rep.Reasons) > 0 {
		b.WriteString("## Reasons\n\n")
		b.WriteString("| Code | Check | Message |\n| --- | --- | --- |\n")
		for _, r := range rep.Reasons {
			id := r.CheckID
			if id == "" {
				id = ""
			}
			b.WriteString("| " + plain(r.Code) + " | " + plain(id) + " | " + EscapeUntrusted(r.Message) + " |\n")
		}
		b.WriteString("\n")
	}
	if len(rep.Checks) > 0 {
		b.WriteString("## Checks\n\n")
		b.WriteString("| Check | Adapter | Result | Detail |\n| --- | --- | --- | --- |\n")
		for _, chk := range rep.Checks {
			status := "fail"
			if chk.OK {
				status = "pass"
			}
			b.WriteString("| " + plain(chk.ID) + " | " + plain(chk.Adapter) + " | " + status + " | " + plain(chk.Detail) + " |\n")
		}
		var excerpts []string
		for _, chk := range rep.Checks {
			for _, s := range chk.Samples {
				line := "- " + plain(chk.ID) + ": " + EscapeUntrusted(s.Name)
				if s.Message != "" {
					line += " — " + EscapeUntrusted(s.Message)
				}
				excerpts = append(excerpts, line)
			}
		}
		if len(excerpts) > 0 {
			b.WriteString("\nUntrusted report excerpts:\n\n")
			for _, line := range excerpts {
				b.WriteString(line)
				b.WriteByte('\n')
			}
			b.WriteByte('\n')
		}
	}
	b.WriteString("## Target\n\n")
	if rep.CommitSHA != "" {
		b.WriteString("- Commit: `" + plain(rep.CommitSHA) + "`\n")
	}
	if rep.BaseSHA != "" {
		b.WriteString("- Base: `" + plain(rep.BaseSHA) + "`\n")
	}
	if rep.PolicyDigest != "" {
		b.WriteString("- Policy digest: `" + plain(rep.PolicyDigest) + "`\n")
	}
	if rep.KeyID != "" {
		b.WriteString("- Signing key: `" + plain(rep.KeyID) + "` (" + plain(rep.Algorithm) + ")\n")
	}
	if len(rep.Profiles) > 0 {
		b.WriteString("- Profiles: `" + plain(strings.Join(rep.Profiles, "`, `")) + "`\n")
	}
	if len(rep.Notes) > 0 {
		b.WriteString("\n## Notes\n\n")
		for _, n := range rep.Notes {
			b.WriteString("- " + plain(n) + "\n")
		}
	}
	return b.String()
}

func reportOf(v attest.Verdict) *attest.Report {
	return attest.MatchVerdict(v, reportHandler{})
}

type reportHandler struct{}

func (reportHandler) VerifiedPass(v attest.VerifiedPass) *attest.Report { return v.Report() }
func (reportHandler) VerifiedNeedsHumanReview(v attest.VerifiedNeedsHumanReview) *attest.Report {
	return v.Report()
}
func (reportHandler) FailedVerification(v attest.FailedVerification) *attest.Report {
	return v.Report()
}
func (reportHandler) OfflineVerified(v attest.OfflineVerified) *attest.Report { return v.Report() }

func writeHuman(b *strings.Builder, rep *attest.Report) {
	switch {
	case rep.HumanReview.Required:
		b.WriteString("human review: required\n")
		for _, m := range rep.HumanReview.Matches {
			b.WriteString("  " + oneLine(m.Path) + "  matches  " + oneLine(m.Pattern) + "\n")
		}
	case rep.HumanReview.Evaluated:
		b.WriteString("human review: not required\n")
	default:
		b.WriteString("human review: not evaluated\n")
	}
	b.WriteByte('\n')
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	return s
}

func plain(s string) string {
	s = oneLine(s)
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "`", "'")
	return s
}
