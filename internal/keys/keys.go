// Package keys generates and loads Verlock test keys and the trusted
// public key registry. ECDSA P-256 signatures are raw R||S (64 bytes),
// which matches CryptoKit / Secure Enclave rawRepresentation. Ed25519 is
// for software keys and tests. These private keys are exportable test
// keys, not Secure Enclave keys.
package keys

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/9uiLe/verlock/internal/jsonstrict"
	"github.com/9uiLe/verlock/internal/reason"
)

const (
	// AlgP256 is ECDSA on NIST P-256. Production Mac signing (Step 2) uses
	// this algorithm inside the Secure Enclave.
	AlgP256 = "ecdsa-p256"
	// AlgEd25519 is a software algorithm for tests and non-SE signers.
	AlgEd25519 = "ed25519"

	testBanner = "verlock-test-private-key-v1"
)

// PublicKey is one trusted verification key.
type PublicKey struct {
	KeyID     string
	Algorithm string
	Raw       []byte
	NotBefore *time.Time
	NotAfter  *time.Time
	Comment   string

	ecdsa *ecdsa.PublicKey
	ed    ed25519.PublicKey
}

// Signer signs a DSSE pre-authentication encoding.
type Signer interface {
	KeyID() string
	Algorithm() string
	Public() PublicKey
	Sign(pae []byte) ([]byte, error)
}

// PrivateKey is an exportable test key. It must not be described as a
// Secure Enclave key.
type PrivateKey struct {
	pub   PublicKey
	ecdsa *ecdsa.PrivateKey
	ed    ed25519.PrivateKey
}

// KeyID returns the registry identifier for a raw public key.
// keyid = hex(SHA-256(algorithm || "\n" || rawPublicKey)).
func KeyID(algorithm string, raw []byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte(algorithm))
	_, _ = h.Write([]byte{'\n'})
	_, _ = h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}

// Generate creates a new test key pair.
func Generate(algorithm string) (*PrivateKey, error) {
	switch algorithm {
	case AlgP256:
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		raw, err := marshalP256(&priv.PublicKey)
		if err != nil {
			return nil, err
		}
		return &PrivateKey{
			pub: PublicKey{
				KeyID:     KeyID(AlgP256, raw),
				Algorithm: AlgP256,
				Raw:       raw,
				ecdsa:     &priv.PublicKey,
			},
			ecdsa: priv,
		}, nil
	case AlgEd25519:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		raw := append([]byte(nil), pub...)
		return &PrivateKey{
			pub: PublicKey{
				KeyID:     KeyID(AlgEd25519, raw),
				Algorithm: AlgEd25519,
				Raw:       raw,
				ed:        append(ed25519.PublicKey(nil), pub...),
			},
			ed: priv,
		}, nil
	default:
		return nil, reason.Ef(reason.TrustInvalid, "unknown algorithm %q", algorithm)
	}
}

func (k *PrivateKey) KeyID() string     { return k.pub.KeyID }
func (k *PrivateKey) Algorithm() string { return k.pub.Algorithm }
func (k *PrivateKey) Public() PublicKey { return k.pub }

// Sign signs the DSSE PAE. ECDSA signs SHA-256(PAE) and returns raw R||S.
// Ed25519 signs the PAE bytes directly. High-S ECDSA signatures are left
// as produced so verification stays compatible with Secure Enclave output.
func (k *PrivateKey) Sign(pae []byte) ([]byte, error) {
	if k.ecdsa != nil {
		sum := sha256.Sum256(pae)
		r, s, err := ecdsa.Sign(rand.Reader, k.ecdsa, sum[:])
		if err != nil {
			return nil, err
		}
		out := make([]byte, 64)
		r.FillBytes(out[:32])
		s.FillBytes(out[32:])
		return out, nil
	}
	if len(k.ed) == ed25519.PrivateKeySize {
		return ed25519.Sign(k.ed, pae), nil
	}
	return nil, errors.New("private key is not initialized")
}

// MarshalTestFile encodes the private key with a banner that marks it as
// a test software key.
func (k *PrivateKey) MarshalTestFile() []byte {
	var secret []byte
	if k.ecdsa != nil {
		secret = make([]byte, 32)
		k.ecdsa.D.FillBytes(secret)
	} else {
		secret = k.ed.Seed()
	}
	var b strings.Builder
	b.WriteString("# Verlock TEST software key. Not a Secure Enclave key. Not for production.\n")
	b.WriteString(testBanner + "\n")
	b.WriteString("algorithm: " + k.Algorithm() + "\n")
	b.WriteString("keyid: " + k.KeyID() + "\n")
	b.WriteString(base64.StdEncoding.EncodeToString(secret) + "\n")
	return []byte(b.String())
}

// ParseTestPrivateKey parses a file written by MarshalTestFile.
func ParseTestPrivateKey(data []byte) (*PrivateKey, error) {
	var (
		sawBanner bool
		algorithm string
		keyid     string
		secretB64 string
	)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch {
		case line == testBanner:
			if sawBanner {
				return nil, reason.E(reason.TrustInvalid, "repeated test-key banner")
			}
			sawBanner = true
		case strings.HasPrefix(line, "algorithm: "):
			if algorithm != "" {
				return nil, reason.E(reason.TrustInvalid, "duplicate algorithm line")
			}
			algorithm = strings.TrimPrefix(line, "algorithm: ")
		case strings.HasPrefix(line, "keyid: "):
			if keyid != "" {
				return nil, reason.E(reason.TrustInvalid, "duplicate keyid line")
			}
			keyid = strings.TrimPrefix(line, "keyid: ")
		default:
			if secretB64 != "" {
				return nil, reason.E(reason.TrustInvalid, "unexpected test-key line")
			}
			secretB64 = line
		}
	}
	if !sawBanner || algorithm == "" || keyid == "" || secretB64 == "" {
		return nil, reason.E(reason.TrustInvalid, "test key file is missing banner, algorithm, keyid, or secret")
	}
	secret, err := base64.StdEncoding.Strict().DecodeString(secretB64)
	if err != nil {
		return nil, reason.Ef(reason.TrustInvalid, "test key secret is not strict base64")
	}
	var pk *PrivateKey
	switch algorithm {
	case AlgP256:
		priv, err := privateFromScalar(secret)
		if err != nil {
			return nil, reason.Ef(reason.TrustInvalid, "invalid P-256 scalar")
		}
		raw, err := marshalP256(&priv.PublicKey)
		if err != nil {
			return nil, err
		}
		pk = &PrivateKey{
			pub: PublicKey{
				KeyID:     KeyID(AlgP256, raw),
				Algorithm: AlgP256,
				Raw:       raw,
				ecdsa:     &priv.PublicKey,
			},
			ecdsa: priv,
		}
	case AlgEd25519:
		if len(secret) != ed25519.SeedSize {
			return nil, reason.E(reason.TrustInvalid, "Ed25519 seed must be 32 bytes")
		}
		priv := ed25519.NewKeyFromSeed(secret)
		pub := priv.Public().(ed25519.PublicKey)
		raw := append([]byte(nil), pub...)
		pk = &PrivateKey{
			pub: PublicKey{
				KeyID:     KeyID(AlgEd25519, raw),
				Algorithm: AlgEd25519,
				Raw:       raw,
				ed:        append(ed25519.PublicKey(nil), pub...),
			},
			ed: priv,
		}
	default:
		return nil, reason.Ef(reason.TrustInvalid, "unknown algorithm %q", algorithm)
	}
	if subtle.ConstantTimeCompare([]byte(pk.KeyID()), []byte(keyid)) != 1 {
		return nil, reason.E(reason.TrustInvalid, "test key keyid does not match the secret")
	}
	return pk, nil
}

// Verify checks a signature over the DSSE PAE.
// ECDSA accepts any R,S in [1, N-1], including high S, so a Secure Enclave
// signature is not rejected for malleability normalization.
func (k PublicKey) Verify(pae, sig []byte) bool {
	switch k.Algorithm {
	case AlgP256:
		if k.ecdsa == nil || len(sig) != 64 {
			return false
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		n := elliptic.P256().Params().N
		if r.Sign() <= 0 || s.Sign() <= 0 || r.Cmp(n) >= 0 || s.Cmp(n) >= 0 {
			return false
		}
		sum := sha256.Sum256(pae)
		return ecdsa.Verify(k.ecdsa, sum[:], r, s)
	case AlgEd25519:
		if len(k.ed) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
			return false
		}
		return ed25519.Verify(k.ed, pae, sig)
	default:
		return false
	}
}

// ValidAt reports whether optional notBefore/notAfter bounds accept now.
func (k PublicKey) ValidAt(now time.Time) error {
	if k.NotBefore != nil && now.Before(*k.NotBefore) {
		return reason.Ef(reason.KeyValidity, "key %s is not valid until %s", k.KeyID, k.NotBefore.Format(time.RFC3339))
	}
	if k.NotAfter != nil && !now.Before(*k.NotAfter) {
		return reason.Ef(reason.KeyValidity, "key %s expired at %s", k.KeyID, k.NotAfter.Format(time.RFC3339))
	}
	return nil
}

// TrustDocument is the trusted-keys.json file.
type TrustDocument struct {
	Version int        `json:"version"`
	Keys    []TrustKey `json:"keys"`
}

// TrustKey is one registry entry.
type TrustKey struct {
	KeyID     string `json:"keyid"`
	Algorithm string `json:"algorithm"`
	PublicKey string `json:"publicKey"`
	NotBefore string `json:"notBefore,omitempty"`
	NotAfter  string `json:"notAfter,omitempty"`
	Comment   string `json:"comment,omitempty"`
}

// TrustStore looks up keys by keyid.
type TrustStore struct {
	byID map[string]PublicKey
}

// Document returns a one-key trust file for this private key's public half.
func (k *PrivateKey) Document() TrustDocument {
	return TrustDocument{
		Version: 1,
		Keys: []TrustKey{{
			KeyID:     k.KeyID(),
			Algorithm: k.Algorithm(),
			PublicKey: base64.StdEncoding.EncodeToString(k.pub.Raw),
		}},
	}
}

// ParseTrust parses trusted-keys.json.
func ParseTrust(data []byte) (*TrustStore, error) {
	if len(data) == 0 || len(data) > 1<<20 {
		return nil, reason.E(reason.TrustInvalid, "trust file is empty or exceeds 1MiB")
	}
	var doc TrustDocument
	if err := jsonstrict.Unmarshal(data, &doc); err != nil {
		var dup *jsonstrict.DuplicateKeyError
		if errors.As(err, &dup) {
			return nil, reason.E(reason.DuplicateJSONKey, dup.Error())
		}
		return nil, reason.E(reason.TrustInvalid, "trust file is not strict JSON")
	}
	if doc.Version != 1 {
		return nil, reason.E(reason.TrustInvalid, "trust version must be 1")
	}
	if len(doc.Keys) == 0 || len(doc.Keys) > 128 {
		return nil, reason.E(reason.TrustInvalid, "trust file must contain 1 to 128 keys")
	}
	store := &TrustStore{byID: make(map[string]PublicKey, len(doc.Keys))}
	for _, entry := range doc.Keys {
		pub, err := parseTrustKey(entry)
		if err != nil {
			return nil, err
		}
		if _, ok := store.byID[pub.KeyID]; ok {
			return nil, reason.Ef(reason.TrustInvalid, "duplicate keyid %s", pub.KeyID)
		}
		store.byID[pub.KeyID] = pub
	}
	return store, nil
}

// Lookup returns the key with this keyid.
func (s *TrustStore) Lookup(keyid string) (PublicKey, bool) {
	if s == nil {
		return PublicKey{}, false
	}
	k, ok := s.byID[keyid]
	return k, ok
}

func parseTrustKey(entry TrustKey) (PublicKey, error) {
	if !hexKeyID.MatchString(entry.KeyID) {
		return PublicKey{}, reason.E(reason.TrustInvalid, "keyid must be 64 lowercase hex characters")
	}
	if entry.Algorithm != AlgP256 && entry.Algorithm != AlgEd25519 {
		return PublicKey{}, reason.Ef(reason.TrustInvalid, "unknown algorithm %q", entry.Algorithm)
	}
	if strings.TrimSpace(entry.PublicKey) != entry.PublicKey || strings.ContainsAny(entry.PublicKey, "\n\r\t ") {
		return PublicKey{}, reason.E(reason.TrustInvalid, "publicKey must be a single-line standard base64 string")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(entry.PublicKey)
	if err != nil {
		return PublicKey{}, reason.E(reason.TrustInvalid, "publicKey is not strict base64")
	}
	pub, err := parsePublic(entry.Algorithm, raw)
	if err != nil {
		return PublicKey{}, err
	}
	if subtle.ConstantTimeCompare([]byte(pub.KeyID), []byte(entry.KeyID)) != 1 {
		return PublicKey{}, reason.E(reason.TrustInvalid, "keyid does not match the public key bytes")
	}
	nb, err := parseBound("notBefore", entry.NotBefore)
	if err != nil {
		return PublicKey{}, err
	}
	na, err := parseBound("notAfter", entry.NotAfter)
	if err != nil {
		return PublicKey{}, err
	}
	if nb != nil && na != nil && !nb.Before(*na) {
		return PublicKey{}, reason.E(reason.TrustInvalid, "notBefore must be earlier than notAfter")
	}
	pub.NotBefore = nb
	pub.NotAfter = na
	pub.Comment = entry.Comment
	return pub, nil
}

func parseBound(name, value string) (*time.Time, error) {
	if value == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return nil, reason.Ef(reason.TrustInvalid, "%s is not RFC3339", name)
	}
	u := t.UTC()
	return &u, nil
}

func parsePublic(algorithm string, raw []byte) (PublicKey, error) {
	switch algorithm {
	case AlgP256:
		ec, err := publicFromUncompressed(raw)
		if err != nil {
			return PublicKey{}, reason.E(reason.TrustInvalid, "publicKey is not an uncompressed P-256 point")
		}
		return PublicKey{KeyID: KeyID(algorithm, raw), Algorithm: algorithm, Raw: append([]byte(nil), raw...), ecdsa: ec}, nil
	case AlgEd25519:
		if len(raw) != ed25519.PublicKeySize {
			return PublicKey{}, reason.E(reason.TrustInvalid, "Ed25519 public key must be 32 bytes")
		}
		ed := append(ed25519.PublicKey(nil), raw...)
		return PublicKey{KeyID: KeyID(algorithm, raw), Algorithm: algorithm, Raw: append([]byte(nil), raw...), ed: ed}, nil
	default:
		return PublicKey{}, reason.Ef(reason.TrustInvalid, "unknown algorithm %q", algorithm)
	}
}

func marshalP256(pub *ecdsa.PublicKey) ([]byte, error) {
	if pub == nil || pub.X == nil || pub.Y == nil || pub.Curve == nil || pub.Curve.Params().Name != "P-256" {
		return nil, fmt.Errorf("not a P-256 public key")
	}
	raw := make([]byte, 65)
	raw[0] = 0x04
	pub.X.FillBytes(raw[1:33])
	pub.Y.FillBytes(raw[33:65])
	if _, err := ecdh.P256().NewPublicKey(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

func publicFromUncompressed(raw []byte) (*ecdsa.PublicKey, error) {
	ecdhPub, err := ecdh.P256().NewPublicKey(raw)
	if err != nil {
		return nil, err
	}
	b := ecdhPub.Bytes()
	if len(b) != 65 || b[0] != 0x04 {
		return nil, fmt.Errorf("unexpected point encoding")
	}
	return &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(b[1:33]),
		Y:     new(big.Int).SetBytes(b[33:65]),
	}, nil
}

func privateFromScalar(d []byte) (*ecdsa.PrivateKey, error) {
	if len(d) != 32 {
		return nil, fmt.Errorf("want 32-byte scalar")
	}
	ecdhPriv, err := ecdh.P256().NewPrivateKey(d)
	if err != nil {
		return nil, err
	}
	raw := ecdhPriv.PublicKey().Bytes()
	pub, err := publicFromUncompressed(raw)
	if err != nil {
		return nil, err
	}
	return &ecdsa.PrivateKey{PublicKey: *pub, D: new(big.Int).SetBytes(d)}, nil
}

var hexKeyID = mustCompileHex()

func mustCompileHex() interface{ MatchString(string) bool } {
	return hexPattern{}
}

// hexPattern avoids pulling regexp into this file's hot path setup while
// still rejecting uppercase and odd lengths. keyids are fixed at 64 chars.
type hexPattern struct{}

func (hexPattern) MatchString(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
