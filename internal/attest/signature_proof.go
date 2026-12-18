package attest

import (
	"time"

	"github.com/9uiLe/verlock/internal/dsse"
	"github.com/9uiLe/verlock/internal/keys"
)

// VerifiedSignatureProof is a DSSE signature this package checked against
// a trust store. The payload bytes are the exact bytes that were signed.
// Other packages cannot mint this value.
type VerifiedSignatureProof struct {
	payload     []byte
	payloadType string
	key         keys.PublicKey
}

// VerifySignature checks envelopeJSON and, on success, mints a proof.
// The caller still has to decide whether payloadType is the in-toto type.
func VerifySignature(envelopeJSON []byte, trust *keys.TrustStore, now time.Time) (VerifiedSignatureProof, error) {
	res, err := dsse.Verify(envelopeJSON, trust, now)
	if err != nil {
		return VerifiedSignatureProof{}, err
	}
	return VerifiedSignatureProof{
		payload:     append([]byte(nil), res.Payload...),
		payloadType: res.PayloadType,
		key:         res.Key,
	}, nil
}

// Issued reports whether VerifySignature produced this value.
func (p VerifiedSignatureProof) Issued() bool { return p.payload != nil }

// Payload is a copy of the signed bytes. A zero proof returns nil.
func (p VerifiedSignatureProof) Payload() []byte {
	if p.payload == nil {
		return nil
	}
	return append([]byte(nil), p.payload...)
}

// PayloadType is the claimed DSSE payload type. It is not trusted until
// the caller compares it with the in-toto media type.
func (p VerifiedSignatureProof) PayloadType() string { return p.payloadType }

// Key is the trust-store key that verified the signature.
func (p VerifiedSignatureProof) Key() keys.PublicKey { return p.key }
