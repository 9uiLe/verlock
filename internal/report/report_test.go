package report

import (
	"strings"
	"testing"

	"github.com/9uiLe/verlock/internal/adapters"
	"github.com/9uiLe/verlock/internal/attest"
	"github.com/9uiLe/verlock/internal/policy"
	"github.com/9uiLe/verlock/internal/reason"
)

func TestEscapeUntrusted(t *testing.T) {
	in := "<script>alert(1)</script> [click](https://evil.example) **x** `tick` | cell\n## pwned"
	got := EscapeUntrusted(in)
	for _, bad := range []string{"<script>", "](https://evil.example)", "\n## pwned", "`tick`"} {
		if strings.Contains(got, bad) {
			t.Fatalf("unescaped %q in %s", bad, got)
		}
	}
	if !strings.Contains(got, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatal(got)
	}
	if !strings.Contains(got, "] (https://evil.example)") {
		t.Fatal(got)
	}
}

func TestMarkdownIncludesEscapedExcerpt(t *testing.T) {
	rep := &attest.Report{
		OK:     false,
		Notice: attest.NoticeContent,
		Reasons: []reason.Reason{{
			Code: reason.JUnitMaxFailed, CheckID: "python/unit", Message: "failed 1",
		}},
		Checks: []attest.CheckResult{{
			ID: "python/unit", Adapter: "junit-xml/v1", Detail: "executed 1, failed 1, errors 0, skipped 0",
			Samples: []adapters.Sample{{
				Name:    "<script>alert(1)</script>",
				Message: "[click](https://evil.example)",
			}},
		}},
		HumanReview: attest.HumanReview{Evaluated: true, Required: true, Matches: []policy.SensitiveMatch{{
			Path: ".github/workflows/ci.yml", Pattern: ".github/**",
		}}},
	}
	md := Markdown(attest.Classify(rep))
	if strings.Contains(md, "<script>") || strings.Contains(md, "](https://evil.example)") {
		t.Fatal(md)
	}
	if !strings.Contains(md, "&lt;script&gt;") || !strings.Contains(md, "Human review required") {
		t.Fatal(md)
	}
}
