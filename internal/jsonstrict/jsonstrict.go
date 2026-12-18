// Package jsonstrict decodes JSON and rejects duplicate keys, unknown
// fields, and trailing values. Signature verification must run on the
// original bytes; this package only parses those bytes afterwards.
package jsonstrict

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

// DuplicateKeyError means an object repeated a key. Encoding/json would
// otherwise keep the last value.
type DuplicateKeyError struct {
	Key string
}

func (e *DuplicateKeyError) Error() string {
	k := e.Key
	if len(k) > 80 {
		k = k[:80]
	}
	return fmt.Sprintf("duplicate JSON key %q", k)
}

// Unmarshal decodes data into v. v should be a pointer to a struct when
// unknown fields must be rejected. Pass a non-struct (for example
// *json.RawMessage or *[]json.RawMessage) to allow unspecified shapes
// while still rejecting duplicate keys and trailing data.
func Unmarshal(data []byte, v any) error {
	if err := Check(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("trailing JSON value")
		}
		return fmt.Errorf("trailing JSON: %w", err)
	}
	return nil
}

// Check walks one JSON value and rejects duplicate object keys and
// trailing data. It does not decode into a Go value.
func Check(data []byte) error {
	if bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
		return fmt.Errorf("JSON BOM is not allowed")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walk(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return fmt.Errorf("trailing JSON value")
		}
		return err
	}
	return nil
}

func walk(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kt.(string)
			if !ok {
				return fmt.Errorf("JSON object key is not a string")
			}
			if _, dup := seen[key]; dup {
				return &DuplicateKeyError{Key: key}
			}
			seen[key] = struct{}{}
			if err := walk(dec); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return fmt.Errorf("JSON object is not closed")
		}
		return nil
	case '[':
		for dec.More() {
			if err := walk(dec); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return fmt.Errorf("JSON array is not closed")
		}
		return nil
	default:
		return fmt.Errorf("unexpected JSON delimiter %q", d)
	}
}
