package adapters

import (
	"strings"
	"testing"

	"github.com/9uiLe/verlock/internal/reason"
)

func TestJUnitCounts(t *testing.T) {
	xml := []byte(`<?xml version="1.0"?>
<testsuites tests="2">
  <testsuite name="s" tests="2" failures="1" errors="0" skipped="1">
    <testcase classname="c" name="ok"/>
    <testcase classname="c" name="skip"><skipped message="later"/></testcase>
    <testcase classname="c" name="bad"><failure message="boom"/></testcase>
  </testsuite>
</testsuites>`)
	// tests attribute 2 but three testcases: mismatch, do not trust the summary.
	res := JUnit(Request{CheckID: "python/unit", Termination: TermNormal, ExitCode: 0, Report: xml})
	if !has(res, reason.JUnitAttr) {
		t.Fatalf("expected attribute mismatch, got %+v", res.Reasons)
	}
	good := []byte(`<testsuite tests="2" failures="1" errors="0" skipped="0">
  <testcase classname="c" name="ok"/>
  <testcase classname="c" name="bad"><failure message="&lt;script&gt;"/></testcase>
</testsuite>`)
	res = JUnit(Request{CheckID: "python/unit", Termination: TermNormal, ExitCode: 0, MinExecuted: 1, MaxFailed: 0, Report: good})
	if !has(res, reason.JUnitMaxFailed) {
		t.Fatalf("maxFailed: %+v detail %s", res.Reasons, res.Detail)
	}
	if res.Detail != "executed 2, failed 1, errors 0, skipped 0" {
		t.Fatal(res.Detail)
	}
	if len(res.Samples) != 1 || !strings.Contains(res.Samples[0].Name, "bad") {
		t.Fatalf("samples %+v", res.Samples)
	}
	pass := []byte(`<testsuite tests="1" failures="0" errors="0" skipped="0"><testcase name="ok"/></testsuite>`)
	res = JUnit(Request{CheckID: "python/unit", Termination: TermNormal, ExitCode: 0, MinExecuted: 1, Report: pass})
	if len(res.Reasons) != 0 {
		t.Fatal(res.Reasons)
	}
	zero := []byte(`<testsuite tests="0" failures="0" errors="0" skipped="0"/>`)
	res = JUnit(Request{CheckID: "python/unit", Termination: TermNormal, ExitCode: 0, MinExecuted: 1, Report: zero})
	if !has(res, reason.JUnitMinExecuted) {
		t.Fatal(res.Reasons)
	}
	skipped := []byte(`<testsuite tests="1" failures="0" errors="0" skipped="1"><testcase name="s"><skipped/></testcase></testsuite>`)
	maxSkip := 0
	res = JUnit(Request{CheckID: "python/unit", Termination: TermNormal, ExitCode: 0, MinExecuted: 1, MaxSkipped: &maxSkip, Report: skipped})
	if !has(res, reason.JUnitMinExecuted) || !has(res, reason.JUnitMaxSkipped) {
		t.Fatal(res.Reasons)
	}
	dup := []byte(`<testsuite tests="2" failures="0" errors="0" skipped="0"><testcase classname="A" name="t"/><testcase classname="A" name="t"/></testsuite>`)
	res = JUnit(Request{CheckID: "python/unit", Termination: TermNormal, ExitCode: 0, Report: dup})
	if !has(res, reason.JUnitDup) {
		t.Fatal(res.Reasons)
	}
	badXML := []byte(`<testsuite><testcase name="a"></testsuite>`)
	res = JUnit(Request{CheckID: "python/unit", Termination: TermNormal, ExitCode: 0, Report: badXML})
	if !has(res, reason.JUnitParse) {
		t.Fatal(res.Reasons)
	}
	xxe := []byte(`<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///tmp/secret">]><testsuite tests="1"><testcase name="t">&xxe;</testcase></testsuite>`)
	res = JUnit(Request{CheckID: "python/unit", Termination: TermNormal, ExitCode: 0, Report: xxe})
	if !has(res, reason.JUnitXXE) {
		t.Fatal(res.Reasons)
	}
	if strings.Contains(res.Reasons[0].Message, "secret") {
		t.Fatal(res.Reasons[0].Message)
	}
	res = JUnit(Request{CheckID: "python/unit", Termination: TermTimeout, ExitCode: -1, MinExecuted: 1, Report: pass})
	if !has(res, reason.Termination) {
		t.Fatal(res.Reasons)
	}
	res = JUnit(Request{CheckID: "python/unit", Termination: TermNormal, ExitCode: 1, WantExit: 0, MinExecuted: 1, Report: pass})
	if !has(res, reason.ExitCode) {
		t.Fatal(res.Reasons)
	}
}

func TestRuff(t *testing.T) {
	res := Ruff(Request{CheckID: "python/lint", Termination: TermNormal, ExitCode: 0, Report: []byte("   \n")})
	if !has(res, reason.RuffEmpty) {
		t.Fatal(res.Reasons)
	}
	res = Ruff(Request{CheckID: "python/lint", Termination: TermNormal, ExitCode: 0, Report: []byte("[]")})
	if len(res.Reasons) != 0 || res.Detail != "violations 0" {
		t.Fatalf("%+v %s", res.Reasons, res.Detail)
	}
	res = Ruff(Request{CheckID: "python/lint", Termination: TermNormal, ExitCode: 0, Report: []byte(`[{"code":"E1","message":"m"}]`)})
	if !has(res, reason.RuffMaxViolations) {
		t.Fatal(res.Reasons)
	}
	res = Ruff(Request{CheckID: "python/lint", Termination: TermNormal, ExitCode: 0, MaxViolations: 1, Report: []byte(`[{"code":"E1","message":"m"}]`)})
	if len(res.Reasons) != 0 {
		t.Fatal(res.Reasons)
	}
	res = Ruff(Request{CheckID: "python/lint", Termination: TermNormal, ExitCode: 0, Report: []byte(`[{"code":"E1","code":"E2"}]`)})
	if !has(res, reason.DuplicateJSONKey) {
		t.Fatal(res.Reasons)
	}
	res = Ruff(Request{CheckID: "python/lint", Termination: TermNormal, ExitCode: 0, Report: []byte(`{"violations":0}`)})
	if !has(res, reason.RuffParse) {
		t.Fatal(res.Reasons)
	}
	res = Ruff(Request{CheckID: "python/lint", Termination: TermNormal, ExitCode: 0, Report: []byte(`[1]`)})
	if !has(res, reason.RuffParse) {
		t.Fatal(res.Reasons)
	}
}

func TestExitCode(t *testing.T) {
	res := ExitCode(Request{CheckID: "web/build", Termination: TermNormal, ExitCode: 0})
	if len(res.Reasons) != 0 {
		t.Fatal(res.Reasons)
	}
	res = ExitCode(Request{CheckID: "web/build", Termination: TermSignal, ExitCode: 15})
	if !has(res, reason.Termination) {
		t.Fatal(res.Reasons)
	}
	res = ExitCode(Request{CheckID: "web/build", Termination: TermStartFailure, ExitCode: -1})
	if !has(res, reason.Termination) {
		t.Fatal(res.Reasons)
	}
	res = ExitCode(Request{CheckID: "web/build", Termination: TermNormal, ExitCode: 2, WantExit: 0})
	if !has(res, reason.ExitCode) {
		t.Fatal(res.Reasons)
	}
	res = ExitCode(Request{CheckID: "web/build", Termination: TermNormal, ExitCode: 1, WantExit: 1})
	if len(res.Reasons) != 0 {
		t.Fatal(res.Reasons)
	}
}

func has(res Result, code string) bool {
	for _, r := range res.Reasons {
		if r.Code == code {
			return true
		}
	}
	return false
}
