package outcome

import "testing"

type names struct{}

func (names) Exited(Exited) string           { return NameNormal }
func (names) TimedOut(TimedOut) string       { return NameTimeout }
func (names) Signaled(Signaled) string       { return NameSignal }
func (names) StartFailed(StartFailed) string { return NameStartFailure }

func TestMatchCoversEveryTermination(t *testing.T) {
	cases := []Termination{Exited{Code: 0}, TimedOut{}, Signaled{Signal: 15}, StartFailed{Detail: "enoent"}}
	want := []string{NameNormal, NameTimeout, NameSignal, NameStartFailure}
	for i, c := range cases {
		if got := MatchTermination(c, names{}); got != want[i] {
			t.Fatalf("%T: %s", c, got)
		}
		name, code, err := Encode(c)
		if err != nil {
			t.Fatal(err)
		}
		back, err := Decode(name, code)
		if err != nil {
			t.Fatal(err)
		}
		if EncodeMust(t, back) != name {
			t.Fatalf("round trip %T", c)
		}
	}
}

func EncodeMust(t *testing.T, v Termination) string {
	t.Helper()
	name, _, err := Encode(v)
	if err != nil {
		t.Fatal(err)
	}
	return name
}

func TestDecodeRejectsCollapsedPairs(t *testing.T) {
	bad := []struct {
		name string
		code int
	}{
		{NameNormal, -1},
		{NameTimeout, 0},
		{NameSignal, 0},
		{NameStartFailure, 1},
		{"yes", 0},
	}
	for _, c := range bad {
		if _, err := Decode(c.name, c.code); err == nil {
			t.Fatalf("accepted %s %d", c.name, c.code)
		}
	}
}

func TestNilTerminationIsNotSuccess(t *testing.T) {
	got := MatchTermination(nil, names{})
	if got != NameStartFailure {
		t.Fatalf("nil matched %s", got)
	}
}
