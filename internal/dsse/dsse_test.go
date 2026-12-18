package dsse

import (
	"bytes"
	"crypto/elliptic"
	"encoding/base64"
	"math/big"
	"testing"
	"time"

	"github.com/9uiLe/verlock/internal/canonjson"
	"github.com/9uiLe/verlock/internal/keys"
	"github.com/9uiLe/verlock/internal/reason"
)

func TestPAEVector(t *testing.T) {
	got := string(PAE("http://example.com/HelloWorld", []byte("hello world")))
	const want = "DSSEv1 29 http://example.com/HelloWorld 11 hello world"
	if got != want {
		t.Fatalf("PAE\n got %q\nwant %q", got, want)
	}
}

func TestRoundTripBothAlgorithms(t *testing.T) {
	for _, alg := range []string{keys.AlgP256, keys.AlgEd25519} {
		t.Run(alg, func(t *testing.T) {
			priv, err := keys.Generate(alg)
			if err != nil {
				t.Fatal(err)
			}
			payload := []byte(`{"a":1,"msg":"a&b<c>"}`)
			env, err := Sign(PayloadTypeInToto, payload, priv)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := canonjson.Marshal(env)
			if err != nil {
				t.Fatal(err)
			}
			trust, err := keys.ParseTrust(mustTrust(t, priv))
			if err != nil {
				t.Fatal(err)
			}
			res, err := Verify(raw, trust, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(res.Payload, payload) {
				t.Fatalf("payload re-encoded: %s", res.Payload)
			}
			if res.PayloadType != PayloadTypeInToto {
				t.Fatal(res.PayloadType)
			}
			if alg == keys.AlgP256 && len(mustSig(t, env)) != 64 {
				t.Fatalf("P-256 signature length %d", len(mustSig(t, env)))
			}
		})
	}
}

func TestTamperAndUnknownKey(t *testing.T) {
	priv, _ := keys.Generate(keys.AlgEd25519)
	other, _ := keys.Generate(keys.AlgEd25519)
	payload := []byte(`{"a":1}`)
	env, err := Sign(PayloadTypeInToto, payload, priv)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := keys.ParseTrust(mustTrust(t, priv))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := canonjson.Marshal(env)
	if _, err := Verify(raw, trust, time.Now()); err != nil {
		t.Fatal(err)
	}
	env.Payload = base64.StdEncoding.EncodeToString([]byte(`{"a":2}`))
	raw, _ = canonjson.Marshal(env)
	if err := verifyCode(raw, trust); err == nil || err.Code != reason.SignatureInvalid {
		t.Fatalf("tamper: %v", err)
	}
	env, _ = Sign(PayloadTypeInToto, payload, priv)
	env.Signatures[0].Sig = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 64))
	raw, _ = canonjson.Marshal(env)
	if err := verifyCode(raw, trust); err == nil || err.Code != reason.SignatureInvalid {
		t.Fatalf("bad sig: %v", err)
	}
	env, _ = Sign(PayloadTypeInToto, payload, other)
	raw, _ = canonjson.Marshal(env)
	if err := verifyCode(raw, trust); err == nil || err.Code != reason.UnknownKey {
		t.Fatalf("unknown: %v", err)
	}
	dup := []byte(`{"payload":"YQ==","payloadType":"t","signatures":[],"payload":"YQ=="}`)
	if err := verifyCode(dup, trust); err == nil || err.Code != reason.DuplicateJSONKey {
		t.Fatalf("dup: %v", err)
	}
}

func TestHighSStillVerifies(t *testing.T) {
	priv, err := keys.Generate(keys.AlgP256)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("payload-bytes")
	env, err := Sign(PayloadTypeInToto, payload, priv)
	if err != nil {
		t.Fatal(err)
	}
	sig := mustSig(t, env)
	n := elliptic.P256().Params().N
	s := new(big.Int).SetBytes(sig[32:])
	s.Sub(n, s)
	s.FillBytes(sig[32:])
	env.Signatures[0].Sig = base64.StdEncoding.EncodeToString(sig)
	raw, _ := canonjson.Marshal(env)
	trust, _ := keys.ParseTrust(mustTrust(t, priv))
	if _, err := Verify(raw, trust, time.Now()); err != nil {
		t.Fatal(err)
	}
	for i := 32; i < 64; i++ {
		sig[i] = 0
	}
	env.Signatures[0].Sig = base64.StdEncoding.EncodeToString(sig)
	raw, _ = canonjson.Marshal(env)
	if err := verifyCode(raw, trust); err == nil || err.Code != reason.SignatureInvalid {
		t.Fatalf("zero S: %v", err)
	}
}

func verifyCode(raw []byte, trust *keys.TrustStore) *reason.Error {
	_, err := Verify(raw, trust, time.Now())
	if err == nil {
		return nil
	}
	coded, ok := err.(*reason.Error)
	if !ok {
		return &reason.Error{Code: "?", Msg: err.Error()}
	}
	return coded
}

func mustTrust(t *testing.T, priv *keys.PrivateKey) []byte {
	t.Helper()
	b, err := canonjson.Marshal(priv.Document())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustSig(t *testing.T, env Envelope) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
