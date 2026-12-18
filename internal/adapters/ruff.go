package adapters

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/9uiLe/verlock/internal/jsonstrict"
	"github.com/9uiLe/verlock/internal/reason"
)

// Ruff evaluates a ruff-json/v1 report. An empty file is an error. A JSON
// empty array is zero violations. Each array element that is an object is
// one violation; summary fields are not consulted.
func Ruff(req Request) Result {
	res := Result{Reasons: processReasons(req)}
	if len(bytes.TrimSpace(req.Report)) == 0 {
		res.Reasons = append(res.Reasons, reason.RC(reason.RuffEmpty, req.CheckID, "ruff report is empty"))
		res.Detail = "ruff report rejected"
		return res
	}
	if len(req.Report) > 20<<20 {
		res.Reasons = append(res.Reasons, reason.RC(reason.RuffParse, req.CheckID, "ruff report exceeds 20MiB"))
		res.Detail = "ruff report rejected"
		return res
	}
	if err := jsonstrict.Check(req.Report); err != nil {
		var dup *jsonstrict.DuplicateKeyError
		if errors.As(err, &dup) {
			res.Reasons = append(res.Reasons, reason.RC(reason.DuplicateJSONKey, req.CheckID, dup.Error()))
		} else {
			res.Reasons = append(res.Reasons, reason.RC(reason.RuffParse, req.CheckID, "ruff report is not a JSON array"))
		}
		res.Detail = "ruff report rejected"
		return res
	}
	var raw []json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(req.Report))
	if err := dec.Decode(&raw); err != nil {
		res.Reasons = append(res.Reasons, reason.RC(reason.RuffParse, req.CheckID, "ruff report is not a JSON array"))
		res.Detail = "ruff report rejected"
		return res
	}
	n := 0
	for _, el := range raw {
		el = bytes.TrimSpace(el)
		if len(el) == 0 || el[0] != '{' {
			res.Reasons = append(res.Reasons, reason.RC(reason.RuffParse, req.CheckID, "ruff report elements must be objects"))
			res.Detail = "ruff report rejected"
			return res
		}
		n++
		if len(res.Samples) < 5 {
			res.Samples = append(res.Samples, ruffSample(el))
		}
	}
	res.Detail = fmt.Sprintf("violations %d", n)
	if n > req.MaxViolations {
		res.Reasons = append(res.Reasons, reason.RC(reason.RuffMaxViolations, req.CheckID,
			fmt.Sprintf("violations %d exceeds maxViolations %d", n, req.MaxViolations)))
	}
	return res
}

func ruffSample(el []byte) Sample {
	var item struct {
		Code     string `json:"code"`
		Message  string `json:"message"`
		Filename string `json:"filename"`
	}
	if err := json.Unmarshal(el, &item); err != nil {
		return Sample{Name: "violation"}
	}
	name := item.Filename
	if item.Code != "" {
		if name != "" {
			name += " "
		}
		name += item.Code
	}
	if name == "" {
		name = "violation"
	}
	return Sample{Name: clip(name), Message: clip(item.Message)}
}
