package ghverify

import (
	"strconv"
	"strings"

	"github.com/9uiLe/verlock/internal/attest"
	"github.com/9uiLe/verlock/internal/report"
)

// Summary is the GitHub step summary for one result.
// Every result and every verdict has its own handler method.
func Summary(r Result) string {
	return MatchResult(r, summaryResult{})
}

type summaryResult struct{}

func (summaryResult) Verified(v Verified) string {
	return attest.MatchVerdict(v.Verdict(), summaryVerdict{info: v.Info()})
}

func (summaryResult) Unavailable(u Unavailable) string {
	var b strings.Builder
	b.WriteString("## Verlock: failed-verification\n\n")
	b.WriteString("The attestation could not be fetched, so nothing was verified. This job exits 1 and should block the merge. ")
	b.WriteString("This is not a passing signature check.\n\n")
	b.WriteString("- Code: `")
	b.WriteString(plain(u.Code()))
	b.WriteString("`\n")
	if u.Message() != "" {
		b.WriteString("- Detail: ")
		b.WriteString(report.EscapeUntrusted(u.Message()))
		b.WriteString("\n")
	}
	b.WriteByte('\n')
	writeProvenance(&b, u.Info())
	b.WriteString("Policy and trusted keys are read from the repository default branch. ")
	b.WriteString("The pull request head is not checked out and its workflow code is not executed.\n")
	return b.String()
}

type summaryVerdict struct{ info Info }

func (h summaryVerdict) VerifiedPass(v attest.VerifiedPass) string {
	return h.body("verified-pass",
		"Verification passed. No changed path matched the sensitive-path patterns. This job exits 0.",
		v, v.Report())
}

func (h summaryVerdict) VerifiedNeedsHumanReview(v attest.VerifiedNeedsHumanReview) string {
	return h.body("verified-needs-human-review",
		"Verification passed, and at least one changed path matches a sensitive-path pattern. This is not a failed signature. This job exits 0 so merge rules and CODEOWNERS can require a person to look. The paths and the attempt history are below.",
		v, v.Report())
}

func (h summaryVerdict) FailedVerification(v attest.FailedVerification) string {
	return h.body("failed-verification",
		"Verification failed. This job exits 1 and should block the merge. A sensitive-path hit does not replace this failure, and a failure is not reported as a pass that needs review.",
		v, v.Report())
}

func (h summaryVerdict) OfflineVerified(v attest.OfflineVerified) string {
	return h.body("offline-verified",
		"The signature and the included checks passed, and changed files were not evaluated. This job exits 0. gha-verify always requests the changed-file list from the GitHub API, so this verdict means that list was not supplied to the verifier.",
		v, v.Report())
}

func (h summaryVerdict) body(verdict, lead string, full attest.Verdict, rep *attest.Report) string {
	var b strings.Builder
	b.WriteString("## Verlock: ")
	b.WriteString(verdict)
	b.WriteString("\n\n")
	b.WriteString(lead)
	b.WriteString("\n\n")
	writeProvenance(&b, h.info)
	if rep != nil && rep.HumanReview.Required {
		b.WriteString("### Sensitive paths\n\n")
		b.WriteString("These changed paths matched the default-branch policy. Verlock does not treat the match as a failed verification.\n\n")
		b.WriteString("| Path | Pattern |\n| --- | --- |\n")
		for _, m := range rep.HumanReview.Matches {
			b.WriteString("| ")
			b.WriteString(report.EscapeUntrusted(m.Path))
			b.WriteString(" | ")
			b.WriteString(report.EscapeUntrusted(m.Pattern))
			b.WriteString(" |\n")
		}
		b.WriteByte('\n')
	}
	writeAttempts(&b, rep)
	b.WriteString("---\n\n")
	b.WriteString(report.Markdown(full))
	return b.String()
}

func writeProvenance(b *strings.Builder, info Info) {
	b.WriteString("### Provenance\n\n")
	if info.Repo != "" {
		b.WriteString("- Repository: `")
		b.WriteString(plain(info.Repo))
		b.WriteString("`\n")
	}
	if info.PullRequest > 0 {
		b.WriteString("- Pull request: `")
		b.WriteString(strconv.Itoa(info.PullRequest))
		b.WriteString("`\n")
	}
	if info.DefaultBranch != "" {
		b.WriteString("- Policy and trust ref: `")
		b.WriteString(plain(info.DefaultBranch))
		b.WriteString("` (repository default branch, not the pull request head)\n")
	}
	if info.BundleRef != "" {
		b.WriteString("- Bundle ref: `")
		b.WriteString(plain(info.BundleRef))
		b.WriteString("`\n")
	}
	if info.BundleCommit != "" {
		b.WriteString("- Bundle commit: `")
		b.WriteString(plain(info.BundleCommit))
		b.WriteString("`\n")
	}
	if info.HeadSHA != "" {
		b.WriteString("- Head: `")
		b.WriteString(plain(info.HeadSHA))
		b.WriteString("`\n")
	}
	if info.BaseSHA != "" {
		b.WriteString("- Base: `")
		b.WriteString(plain(info.BaseSHA))
		b.WriteString("`\n")
	}
	if info.PolicyBlobSHA != "" {
		b.WriteString("- Policy blob: `")
		b.WriteString(plain(info.PolicyBlobSHA))
		b.WriteString("`\n")
	}
	b.WriteByte('\n')
}

func writeAttempts(b *strings.Builder, rep *attest.Report) {
	b.WriteString("### Attempt history\n\n")
	if rep == nil || rep.Attempts == nil {
		b.WriteString("The bundle did not include an attempt log. The verifier does not treat a missing log as a pass or a fail.\n\n")
		return
	}
	log := rep.Attempts
	b.WriteString("Signed observation only. The counts are not the pass/fail bit.\n\n")
	b.WriteString("- Count: `")
	b.WriteString(strconv.Itoa(log.Count))
	b.WriteString("`\n- Failures: `")
	b.WriteString(strconv.Itoa(log.Failures))
	b.WriteString("`\n- Scope: `")
	b.WriteString(plain(log.Scope))
	b.WriteString("`\n\n")
	if len(log.History) == 0 {
		b.WriteString("No attempt entries were included.\n\n")
		return
	}
	b.WriteString("| n | outcome | commit | detail |\n| --- | --- | --- | --- |\n")
	for _, e := range log.History {
		b.WriteString("| ")
		b.WriteString(strconv.Itoa(e.N))
		b.WriteString(" | ")
		b.WriteString(plain(e.Outcome))
		b.WriteString(" | ")
		b.WriteString(plain(e.CommitSHA))
		b.WriteString(" | ")
		b.WriteString(report.EscapeUntrusted(e.Detail))
		b.WriteString(" |\n")
	}
	b.WriteByte('\n')
}

func plain(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "`", "'")
	s = strings.ReplaceAll(s, "|", "/")
	return s
}
