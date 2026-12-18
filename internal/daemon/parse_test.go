package daemon

import "testing"

func TestParseRequestAcceptsGitSHA1AndSHA256(t *testing.T) {
	sha1 := "0123456789abcdef0123456789abcdef01234567"
	sha256 := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for _, sha := range []string{sha1, sha256} {
		req, err := ParseRequest([]byte(`{"repo":"acme/widget","sha":"` + sha + `"}`))
		if err != nil {
			t.Fatal(err)
		}
		if req.SHA != sha || req.PR != 0 {
			t.Fatalf("%+v", req)
		}
	}
	for _, sha := range []string{
		"0123456789abcdef0123456789abcdef0123456",
		"0123456789abcdef0123456789abcdef012345678",
		"0123456789ABCDEF0123456789abcdef01234567",
		"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
		sha256 + "aa",
	} {
		if _, err := ParseRequest([]byte(`{"repo":"acme/widget","sha":"` + sha + `"}`)); err == nil {
			t.Fatalf("accepted %s", sha)
		}
	}
}
