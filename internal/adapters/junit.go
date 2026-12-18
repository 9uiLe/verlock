package adapters

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"strconv"

	"github.com/9uiLe/verlock/internal/reason"
)

const (
	maxXMLBytes = 20 << 20
	maxDepth    = 32
	maxTokens   = 2_000_000
	maxTests    = 100_000
)

type junitObs struct {
	executed int
	failed   int
	errors   int
	skipped  int
	samples  []Sample
}

// JUnit evaluates a junit-xml/v1 report from its leaf testcase elements.
// Suite summary attributes are checked against those elements and are not
// used as the counts themselves.
func JUnit(req Request) Result {
	res := Result{Reasons: processReasons(req)}
	obs, err := parseJUnit(req.Report)
	if err != nil {
		res.Reasons = append(res.Reasons, reason.RC(err.code, req.CheckID, err.msg))
		res.Detail = "junit report rejected"
		res.Samples = err.samples
		return res
	}
	res.Detail = fmt.Sprintf("executed %d, failed %d, errors %d, skipped %d",
		obs.executed, obs.failed, obs.errors, obs.skipped)
	res.Samples = obs.samples
	if obs.executed < req.MinExecuted {
		res.Reasons = append(res.Reasons, reason.RC(reason.JUnitMinExecuted, req.CheckID,
			fmt.Sprintf("executed %d is below minExecuted %d", obs.executed, req.MinExecuted)))
	}
	if obs.failed > req.MaxFailed {
		res.Reasons = append(res.Reasons, reason.RC(reason.JUnitMaxFailed, req.CheckID,
			fmt.Sprintf("failed %d exceeds maxFailed %d", obs.failed, req.MaxFailed)))
	}
	if obs.errors > req.MaxErrors {
		res.Reasons = append(res.Reasons, reason.RC(reason.JUnitMaxErrors, req.CheckID,
			fmt.Sprintf("errors %d exceeds maxErrors %d", obs.errors, req.MaxErrors)))
	}
	if req.MaxSkipped != nil && obs.skipped > *req.MaxSkipped {
		res.Reasons = append(res.Reasons, reason.RC(reason.JUnitMaxSkipped, req.CheckID,
			fmt.Sprintf("skipped %d exceeds maxSkipped %d", obs.skipped, *req.MaxSkipped)))
	}
	return res
}

type junitErr struct {
	code    string
	msg     string
	samples []Sample
}

func (e *junitErr) Error() string { return e.msg }

type suiteFrame struct {
	tests, failures, errors, skipped *int
	leaves, failed, errs, skips      int
}

type tcFrame struct {
	name, className       string
	failed, errored, skip bool
	message               string
	childCases            int
}

func parseJUnit(data []byte) (junitObs, *junitErr) {
	if len(data) == 0 || len(bytes.TrimSpace(data)) == 0 {
		return junitObs{}, &junitErr{code: reason.JUnitParse, msg: "junit report is empty"}
	}
	if len(data) > maxXMLBytes {
		return junitObs{}, &junitErr{code: reason.JUnitParse, msg: "junit report exceeds 20MiB"}
	}
	if looksLikeXXE(data) {
		return junitObs{}, &junitErr{code: reason.JUnitXXE, msg: "junit report contains a DOCTYPE or entity declaration"}
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.CharsetReader = func(string, io.Reader) (io.Reader, error) {
		return nil, fmt.Errorf("unsupported charset")
	}
	var (
		suites   []suiteFrame
		cases    []tcFrame
		depth    int
		tokens   int
		sawSuite bool
		ids      = map[string]struct{}{}
		samples  []Sample
		leaves   int
		failed   int
		errs     int
		skips    int
	)
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return junitObs{}, &junitErr{code: reason.JUnitParse, msg: "XML is not well formed"}
		}
		tokens++
		if tokens > maxTokens {
			return junitObs{}, &junitErr{code: reason.JUnitParse, msg: "junit report exceeds the token limit"}
		}
		switch t := tok.(type) {
		case xml.Directive:
			return junitObs{}, &junitErr{code: reason.JUnitXXE, msg: "junit report contains a DOCTYPE or entity declaration"}
		case xml.ProcInst:
			if t.Target != "xml" || tokens != 1 {
				return junitObs{}, &junitErr{code: reason.JUnitParse, msg: "unexpected XML processing instruction"}
			}
		case xml.StartElement:
			depth++
			if depth > maxDepth {
				return junitObs{}, &junitErr{code: reason.JUnitParse, msg: "junit report is nested too deeply"}
			}
			attrs, aerr := attrMap(t)
			if aerr != nil {
				return junitObs{}, &junitErr{code: reason.JUnitParse, msg: "duplicate XML attribute"}
			}
			switch t.Name.Local {
			case "testsuites", "testsuite":
				sawSuite = true
				frame := suiteFrame{}
				if v, ok := attrs["tests"]; ok {
					n, nerr := countAttr(v)
					if nerr != nil {
						return junitObs{}, nerr
					}
					frame.tests = &n
				}
				if v, ok := attrs["failures"]; ok {
					n, nerr := countAttr(v)
					if nerr != nil {
						return junitObs{}, nerr
					}
					frame.failures = &n
				}
				if v, ok := attrs["errors"]; ok {
					n, nerr := countAttr(v)
					if nerr != nil {
						return junitObs{}, nerr
					}
					frame.errors = &n
				}
				if v, ok := attrs["skipped"]; ok {
					n, nerr := countAttr(v)
					if nerr != nil {
						return junitObs{}, nerr
					}
					frame.skipped = &n
				}
				suites = append(suites, frame)
			case "testcase":
				if len(suites) == 0 {
					return junitObs{}, &junitErr{code: reason.JUnitParse, msg: "testcase is outside a testsuite"}
				}
				name := attrs["name"]
				if name == "" {
					return junitObs{}, &junitErr{code: reason.JUnitParse, msg: "testcase is missing a name"}
				}
				cases = append(cases, tcFrame{name: name, className: attrs["classname"]})
			case "failure", "error", "skipped":
				if len(cases) == 0 {
					return junitObs{}, &junitErr{code: reason.JUnitParse, msg: t.Name.Local + " is outside a testcase"}
				}
				cur := &cases[len(cases)-1]
				switch t.Name.Local {
				case "failure":
					cur.failed = true
				case "error":
					cur.errored = true
				case "skipped":
					cur.skip = true
				}
				if cur.message == "" {
					cur.message = attrs["message"]
				}
			}
		case xml.EndElement:
			if depth == 0 {
				return junitObs{}, &junitErr{code: reason.JUnitParse, msg: "XML is not well formed"}
			}
			depth--
			switch t.Name.Local {
			case "testcase":
				if len(cases) == 0 {
					return junitObs{}, &junitErr{code: reason.JUnitParse, msg: "XML is not well formed"}
				}
				cur := cases[len(cases)-1]
				cases = cases[:len(cases)-1]
				if len(cases) > 0 {
					cases[len(cases)-1].childCases++
				}
				if cur.childCases > 0 {
					if cur.failed || cur.errored || cur.skip {
						return junitObs{}, &junitErr{code: reason.JUnitParse, msg: "nested testcase also records a result"}
					}
					continue
				}
				if cur.skip && (cur.failed || cur.errored) {
					return junitObs{}, &junitErr{code: reason.JUnitParse, msg: "testcase is both skipped and failed"}
				}
				id := cur.className + "\x00" + cur.name
				if _, dup := ids[id]; dup {
					return junitObs{}, &junitErr{
						code:    reason.JUnitDup,
						msg:     "duplicate testcase identifier",
						samples: []Sample{{Name: clip(cur.className + "/" + cur.name), Message: clip(cur.message)}},
					}
				}
				ids[id] = struct{}{}
				if leaves >= maxTests {
					return junitObs{}, &junitErr{code: reason.JUnitParse, msg: "too many testcases"}
				}
				leaves++
				if cur.skip {
					skips++
				}
				if cur.failed {
					failed++
				}
				if cur.errored {
					errs++
				}
				for i := range suites {
					suites[i].leaves++
					if cur.skip {
						suites[i].skips++
					}
					if cur.failed {
						suites[i].failed++
					}
					if cur.errored {
						suites[i].errs++
					}
				}
				if (cur.failed || cur.errored || cur.skip) && len(samples) < 5 {
					samples = append(samples, Sample{Name: clip(cur.className + "/" + cur.name), Message: clip(cur.message)})
				}
			case "testsuite", "testsuites":
				if len(suites) == 0 {
					return junitObs{}, &junitErr{code: reason.JUnitParse, msg: "XML is not well formed"}
				}
				frame := suites[len(suites)-1]
				suites = suites[:len(suites)-1]
				if msg := mismatch(frame); msg != "" {
					return junitObs{}, &junitErr{code: reason.JUnitAttr, msg: msg}
				}
			}
		}
	}
	if depth != 0 || len(suites) != 0 || len(cases) != 0 {
		return junitObs{}, &junitErr{code: reason.JUnitParse, msg: "XML is not well formed"}
	}
	if !sawSuite {
		return junitObs{}, &junitErr{code: reason.JUnitParse, msg: "junit report has no testsuite"}
	}
	return junitObs{
		executed: leaves - skips,
		failed:   failed,
		errors:   errs,
		skipped:  skips,
		samples:  samples,
	}, nil
}

func mismatch(f suiteFrame) string {
	if f.tests != nil && *f.tests != f.leaves {
		return fmt.Sprintf("tests attribute %d does not match %d leaf testcase elements", *f.tests, f.leaves)
	}
	if f.failures != nil && *f.failures != f.failed {
		return fmt.Sprintf("failures attribute %d does not match %d failed testcases", *f.failures, f.failed)
	}
	if f.errors != nil && *f.errors != f.errs {
		return fmt.Sprintf("errors attribute %d does not match %d error testcases", *f.errors, f.errs)
	}
	if f.skipped != nil && *f.skipped != f.skips {
		return fmt.Sprintf("skipped attribute %d does not match %d skipped testcases", *f.skipped, f.skips)
	}
	return ""
}

func attrMap(se xml.StartElement) (map[string]string, error) {
	out := make(map[string]string, len(se.Attr))
	seen := make(map[string]struct{}, len(se.Attr))
	for _, a := range se.Attr {
		key := a.Name.Space + "\x00" + a.Name.Local
		if _, ok := seen[key]; ok {
			return nil, fmt.Errorf("duplicate")
		}
		seen[key] = struct{}{}
		if a.Name.Space == "" {
			out[a.Name.Local] = a.Value
		}
	}
	return out, nil
}

func countAttr(v string) (int, *junitErr) {
	if v == "" || (v[0] == '0' && len(v) > 1) || v[0] < '0' || v[0] > '9' {
		return 0, &junitErr{code: reason.JUnitParse, msg: "suite count attribute is not a canonical integer"}
	}
	for _, c := range v {
		if c < '0' || c > '9' {
			return 0, &junitErr{code: reason.JUnitParse, msg: "suite count attribute is not a canonical integer"}
		}
	}
	n, err := strconv.Atoi(v)
	if err != nil || n > maxTests {
		return 0, &junitErr{code: reason.JUnitParse, msg: "suite count attribute is out of range"}
	}
	return n, nil
}

func looksLikeXXE(b []byte) bool {
	l := bytes.ToLower(b)
	return bytes.Contains(l, []byte("<!doctype")) || bytes.Contains(l, []byte("<!entity"))
}
