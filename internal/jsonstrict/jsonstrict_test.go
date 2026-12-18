package jsonstrict

import "testing"

func TestRejectsDuplicateKeysAndTrailingValues(t *testing.T) {
	var v map[string]int
	if err := Unmarshal([]byte(`{"a":1,"a":2}`), &v); err == nil {
		t.Fatal("duplicate key accepted")
	} else if _, ok := err.(*DuplicateKeyError); !ok {
		t.Fatalf("got %T", err)
	}
	if err := Unmarshal([]byte(`{"a":1}{"b":2}`), &v); err == nil {
		t.Fatal("trailing value accepted")
	}
	if err := Unmarshal([]byte("\xef\xbb\xbf{\"a\":1}"), &v); err == nil {
		t.Fatal("BOM accepted")
	}
	if err := Unmarshal([]byte("{\"a\":1} \n"), &v); err != nil {
		t.Fatal(err)
	}
	if v["a"] != 1 {
		t.Fatalf("value %v", v)
	}
}

func TestNestedDuplicate(t *testing.T) {
	if err := Check([]byte(`[{"code":"E","code":"F"}]`)); err == nil {
		t.Fatal("nested duplicate accepted")
	}
}
