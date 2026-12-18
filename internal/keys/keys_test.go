package keys

import (
	"encoding/json"
	"testing"
	"time"
)

func TestPrivateRoundTripAndTrustWindow(t *testing.T) {
	for _, alg := range []string{AlgP256, AlgEd25519} {
		priv, err := Generate(alg)
		if err != nil {
			t.Fatal(err)
		}
		again, err := ParseTestPrivateKey(priv.MarshalTestFile())
		if err != nil {
			t.Fatal(err)
		}
		if again.KeyID() != priv.KeyID() {
			t.Fatal("keyid changed")
		}
		msg := []byte("pae-bytes")
		sig, err := priv.Sign(msg)
		if err != nil {
			t.Fatal(err)
		}
		if !again.Public().Verify(msg, sig) {
			t.Fatal("verify failed")
		}
		doc := priv.Document()
		doc.Keys[0].NotAfter = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
		raw := mustJSON(t, doc)
		store, err := ParseTrust(raw)
		if err != nil {
			t.Fatal(err)
		}
		pub, ok := store.Lookup(priv.KeyID())
		if !ok {
			t.Fatal("missing key")
		}
		if err := pub.ValidAt(time.Now()); err == nil {
			t.Fatal("expired key accepted")
		}
	}
}

func TestTrustRejectsMismatchedKeyID(t *testing.T) {
	priv, err := Generate(AlgEd25519)
	if err != nil {
		t.Fatal(err)
	}
	doc := priv.Document()
	doc.Keys[0].KeyID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if _, err := ParseTrust(mustJSON(t, doc)); err == nil {
		t.Fatal("mismatched keyid accepted")
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
