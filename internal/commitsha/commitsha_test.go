package commitsha

import "testing"

func TestValidLengths(t *testing.T) {
	sha1 := "0123456789abcdef0123456789abcdef01234567"
	sha256 := sha1 + "89abcdef0123456789abcdef"
	alg, ok := Algorithm(sha1)
	if !Valid(sha1) || !ok || alg != "sha1" {
		t.Fatal("sha1")
	}
	alg, ok = Algorithm(sha256)
	if !Valid(sha256) || !ok || alg != "sha256" {
		t.Fatal("sha256")
	}
	for _, bad := range []string{
		"",
		sha1[:39],
		sha1 + "a",
		sha256[:63],
		sha256 + "a",
		"0123456789ABCDEF0123456789abcdef01234567",
		"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
		sha1 + "gg",
	} {
		if Valid(bad) {
			t.Fatalf("accepted %q", bad)
		}
	}
}
