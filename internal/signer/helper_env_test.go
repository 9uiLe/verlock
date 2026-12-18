package signer

import (
	"os"
	"strings"
	"testing"
)

func TestHelperEnvForwardsGORACEOnly(t *testing.T) {
	t.Setenv("PATH", "/usr/bin:/bin")
	prev, had := os.LookupEnv("GORACE")
	t.Cleanup(func() {
		if had {
			os.Setenv("GORACE", prev)
			return
		}
		os.Unsetenv("GORACE")
	})

	os.Unsetenv("GORACE")
	if got := helperEnv(); len(got) != 2 || got[0] != "PATH=/usr/bin:/bin" || got[1] != "LANG=C" {
		t.Fatalf("unset GORACE: %v", got)
	}

	os.Setenv("GORACE", "atexit_sleep_ms=0")
	got := helperEnv()
	if len(got) != 3 || got[2] != "GORACE=atexit_sleep_ms=0" {
		t.Fatalf("set GORACE: %v", got)
	}
	if strings.Join(got[:2], "\n") != "PATH=/usr/bin:/bin\nLANG=C" {
		t.Fatalf("prefix changed: %v", got)
	}

	os.Unsetenv("GORACE")
	// A NUL cannot be stored in the process environment. The attempt must
	// not leave a GORACE entry for the helper.
	_ = os.Setenv("GORACE", "atexit_sleep_ms=0\x00nope")
	got = helperEnv()
	if len(got) != 2 || got[0] != "PATH=/usr/bin:/bin" || got[1] != "LANG=C" {
		t.Fatalf("NUL GORACE was forwarded: %v", got)
	}
	for _, e := range got {
		if strings.ContainsRune(e, 0) || strings.Contains(e, "nope") {
			t.Fatalf("NUL GORACE was forwarded: %v", got)
		}
	}
}
