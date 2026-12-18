// Package dsse implements the DSSE envelope used by in-toto Statement v1.
//
// The signature input is the DSSE pre-authentication encoding (PAE) of the
// raw payload bytes. Verification never re-encodes JSON. ECDSA P-256
// signatures are 64-byte R||S so a future Secure Enclave signer can produce
// them with CryptoKit's rawRepresentation. go-securesystemslib's ECDSA
// signer emits ASN.1, which would not match that encoding, so this package
// uses crypto/ecdsa and crypto/ed25519 directly.
package dsse

import (
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/9uiLe/verlock/internal/jsonstrict"
	"github.com/9uiLe/verlock/internal/keys"
	"github.com/9uiLe/verlock/internal/reason"
)

// PayloadTypeInToto is the DSSE payloadType for an in-toto statement.
const PayloadTypeInToto = "application/vnd.in-toto+json"

// Envelope is a DSSE envelope. Field order is the order we write.
type Envelope struct {
	Payload     string      `json:"payload"`
	PayloadType string      `json:"payloadType"`
	Signatures  []Signature `json:"signatures"`
}

// Signature is one DSSE signature. keyid selects a trusted key; it is not
// itself evidence.
type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// Result is a successful signature check. Payload is the exact decoded body.
type Result struct {
	Payload     []byte
	PayloadType string
	Key         keys.PublicKey
}

// PAE returns DSSEv1 SP len(type) SP type SP len(body) SP body.
func PAE(payloadType string, payload []byte) []byte {
	prefix := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	out := make([]byte, len(prefix)+len(payload))
	copy(out, prefix)
	copy(out[len(prefix):], payload)
	return out
}

// Sign seals payload under payloadType. The signed bytes are payload as
// given, not a re-marshal of their JSON.
func Sign(payloadType string, payload []byte, signer keys.Signer) (Envelope, error) {
	if signer == nil {
		return Envelope{}, reason.E(reason.EnvelopeInvalid, "missing signer")
	}
	if payloadType == "" || len(payload) == 0 {
		return Envelope{}, reason.E(reason.EnvelopeInvalid, "empty payload")
	}
	sig, err := signer.Sign(PAE(payloadType, payload))
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{
		Payload:     base64.StdEncoding.EncodeToString(payload),
		PayloadType: payloadType,
		Signatures: []Signature{{
			KeyID: signer.KeyID(),
			Sig:   base64.StdEncoding.EncodeToString(sig),
		}},
	}, nil
}

// Verify checks envelopeJSON against trust using the claimed payloadType in
// the PAE. The caller checks that payloadType is the in-toto media type
// after the signature succeeds, so an unauthenticated type is not reported
// as a trusted mismatch.
func Verify(envelopeJSON []byte, trust *keys.TrustStore, now time.Time) (Result, error) {
	if len(envelopeJSON) == 0 || len(envelopeJSON) > 2<<20 {
		return Result{}, reason.E(reason.EnvelopeInvalid, "envelope is empty or exceeds 2MiB")
	}
	var env Envelope
	if err := jsonstrict.Unmarshal(envelopeJSON, &env); err != nil {
		var dup *jsonstrict.DuplicateKeyError
		if errors.As(err, &dup) {
			return Result{}, reason.E(reason.DuplicateJSONKey, dup.Error())
		}
		return Result{}, reason.E(reason.EnvelopeInvalid, "envelope is not strict JSON")
	}
	if len(env.Signatures) != 1 {
		return Result{}, reason.E(reason.EnvelopeInvalid, "envelope must contain exactly one signature")
	}
	if env.PayloadType == "" || len(env.PayloadType) > 256 {
		return Result{}, reason.E(reason.EnvelopeInvalid, "payloadType is missing or too long")
	}
	payload, err := strictBase64(env.Payload)
	if err != nil || len(payload) == 0 || len(payload) > 2<<20 {
		return Result{}, reason.E(reason.EnvelopeInvalid, "payload is not strict base64 within the size limit")
	}
	sig, err := strictBase64(env.Signatures[0].Sig)
	if err != nil || len(sig) == 0 || len(sig) > 256 {
		return Result{}, reason.E(reason.EnvelopeInvalid, "signature is not strict base64")
	}
	key, ok := trust.Lookup(env.Signatures[0].KeyID)
	if !ok {
		return Result{}, reason.Ef(reason.UnknownKey, "keyid %s is not in the trust store", env.Signatures[0].KeyID)
	}
	if !key.Verify(PAE(env.PayloadType, payload), sig) {
		return Result{}, reason.E(reason.SignatureInvalid, "signature does not match the trusted key and payload")
	}
	if err := key.ValidAt(now); err != nil {
		var coded *reason.Error
		if errors.As(err, &coded) {
			return Result{}, coded
		}
		return Result{}, reason.E(reason.KeyValidity, err.Error())
	}
	return Result{Payload: payload, PayloadType: env.PayloadType, Key: key}, nil
}

func strictBase64(s string) ([]byte, error) {
	if s == "" || stringsContainsSpace(s) {
		return nil, fmt.Errorf("empty or padded with whitespace")
	}
	return base64.StdEncoding.Strict().DecodeString(s)
}

func stringsContainsSpace(s string) bool {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\n', '\r', '\t':
			return true
		}
	}
	return false
}
