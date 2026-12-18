// Package canonjson emits compact JSON with stable struct field order
// and without HTML escaping, so policy digests and signed payloads do not
// depend on encoding/json's \u003c / \u003e / \u0026 substitutions.
package canonjson

import (
	"bytes"
	"encoding/json"
)

// Marshal encodes v as a single line of JSON with no trailing newline.
func Marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	b := buf.Bytes()
	if len(b) > 0 && b[len(b)-1] == '\n' {
		b = b[:len(b)-1]
	}
	return b, nil
}
