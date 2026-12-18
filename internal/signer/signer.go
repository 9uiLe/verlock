// Package signer is the boundary that produces a DSSE signature.
// The software implementation is the Step 1 test key. The executable
// implementation speaks a stdin/stdout protocol to the macOS Secure Enclave helper.
package signer

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/9uiLe/verlock/internal/jsonstrict"
	"github.com/9uiLe/verlock/internal/keys"
)

// Signer signs a DSSE pre-authentication encoding and can name its public key.
type Signer interface {
	KeyID() string
	Algorithm() string
	Public() keys.PublicKey
	Sign(ctx context.Context, pae []byte) ([]byte, error)
}

// Software signs with an exportable test key.
type Software struct {
	Key *keys.PrivateKey
}

func (s Software) KeyID() string          { return s.Key.KeyID() }
func (s Software) Algorithm() string      { return s.Key.Algorithm() }
func (s Software) Public() keys.PublicKey { return s.Key.Public() }
func (s Software) Sign(ctx context.Context, pae []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.Key == nil {
		return nil, errors.New("missing test key")
	}
	return s.Key.Sign(pae)
}

// Keys adapts Signer to the DSSE signer used by the bundle builder.
func Keys(ctx context.Context, s Signer) keys.Signer {
	return keyAdapter{ctx: ctx, s: s}
}

type keyAdapter struct {
	ctx context.Context
	s   Signer
}

func (a keyAdapter) KeyID() string          { return a.s.KeyID() }
func (a keyAdapter) Algorithm() string      { return a.s.Algorithm() }
func (a keyAdapter) Public() keys.PublicKey { return a.s.Public() }
func (a keyAdapter) Sign(pae []byte) ([]byte, error) {
	return a.s.Sign(a.ctx, pae)
}

// ProtocolJSON sends {"op":"sign"|"pubkey"} and reads one JSON object back.
const ProtocolJSON = "json"

// ProtocolRaw writes the PAE bytes to sign's stdin and expects base64 on stdout.
// pubkey's stdout is a one-key trusted-keys.json document.
const ProtocolRaw = "raw"

// ExecConfig selects an external signer executable. Arguments are an argv,
// never a shell command line.
type ExecConfig struct {
	// Argv is the JSON-protocol executable and its arguments.
	Argv []string
	// SignArgv and PubkeyArgv are the raw-protocol commands.
	SignArgv   []string
	PubkeyArgv []string
	Protocol   string
	Timeout    time.Duration
}

// Exec is a signer that has already loaded its public key from the helper.
type Exec struct {
	cfg ExecConfig
	pub keys.PublicKey
}

// NewExec loads the helper public key and checks the key id.
func NewExec(ctx context.Context, cfg ExecConfig) (*Exec, error) {
	if cfg.Protocol == "" {
		cfg.Protocol = ProtocolRaw
	}
	if cfg.Protocol != ProtocolJSON && cfg.Protocol != ProtocolRaw {
		return nil, errors.New("signer protocol must be json or raw")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	if err := checkArgv(cfg.command("pubkey")); err != nil {
		return nil, err
	}
	if err := checkArgv(cfg.command("sign")); err != nil {
		return nil, err
	}
	e := &Exec{cfg: cfg}
	pub, err := e.fetchPublic(ctx)
	if err != nil {
		return nil, err
	}
	e.pub = pub
	return e, nil
}

func (e *Exec) KeyID() string          { return e.pub.KeyID }
func (e *Exec) Algorithm() string      { return e.pub.Algorithm }
func (e *Exec) Public() keys.PublicKey { return e.pub }

func (e *Exec) Sign(ctx context.Context, pae []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(pae) == 0 || len(pae) > 4<<20 {
		return nil, errors.New("PAE is empty or too large")
	}
	var in []byte
	var err error
	if e.cfg.Protocol == ProtocolJSON {
		in, err = json.Marshal(map[string]string{
			"op":  "sign",
			"pae": base64.StdEncoding.EncodeToString(pae),
		})
		if err != nil {
			return nil, err
		}
	} else {
		in = pae
	}
	out, err := runHelper(ctx, e.cfg.command("sign"), in, e.cfg.Timeout)
	if err != nil {
		return nil, err
	}
	var sig []byte
	if e.cfg.Protocol == ProtocolJSON {
		var resp struct {
			Signature string `json:"signature"`
			Error     string `json:"error"`
		}
		if err := jsonstrict.Unmarshal(out, &resp); err != nil {
			return nil, fmt.Errorf("signer json: %w", err)
		}
		if resp.Error != "" {
			return nil, errors.New("signer: " + clip(resp.Error))
		}
		sig, err = base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(resp.Signature))
		if err != nil {
			return nil, errors.New("signer signature is not standard base64")
		}
	} else {
		sig, err = base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(out)))
		if err != nil {
			return nil, errors.New("signer signature is not standard base64")
		}
	}
	if len(sig) != 64 {
		return nil, errors.New("signer signature must be 64 bytes")
	}
	if !e.pub.Verify(pae, sig) {
		return nil, errors.New("signer signature does not match the helper public key")
	}
	return sig, nil
}

func (e *Exec) fetchPublic(ctx context.Context) (keys.PublicKey, error) {
	var in []byte
	if e.cfg.Protocol == ProtocolJSON {
		var err error
		in, err = json.Marshal(map[string]string{"op": "pubkey"})
		if err != nil {
			return keys.PublicKey{}, err
		}
	}
	out, err := runHelper(ctx, e.cfg.command("pubkey"), in, e.cfg.Timeout)
	if err != nil {
		return keys.PublicKey{}, err
	}
	if e.cfg.Protocol == ProtocolJSON {
		var resp struct {
			Algorithm string `json:"algorithm"`
			PublicKey string `json:"publicKey"`
			Error     string `json:"error"`
		}
		if err := jsonstrict.Unmarshal(out, &resp); err != nil {
			return keys.PublicKey{}, fmt.Errorf("signer json: %w", err)
		}
		if resp.Error != "" {
			return keys.PublicKey{}, errors.New("signer: " + clip(resp.Error))
		}
		return parsePublic(resp.Algorithm, resp.PublicKey)
	}
	store, err := keys.ParseTrust(out)
	if err != nil {
		return keys.PublicKey{}, err
	}
	// ParseTrust accepts 1 to 128 keys. Require the helper to publish exactly one
	// by reading the document again.
	var doc keys.TrustDocument
	if err := jsonstrict.Unmarshal(bytes.TrimSpace(out), &doc); err != nil {
		return keys.PublicKey{}, err
	}
	if len(doc.Keys) != 1 {
		return keys.PublicKey{}, errors.New("signer pubkey must contain exactly one key")
	}
	key, ok := store.Lookup(doc.Keys[0].KeyID)
	if !ok {
		return keys.PublicKey{}, errors.New("signer pubkey was not loaded")
	}
	return key, nil
}

func parsePublic(algorithm, b64 string) (keys.PublicKey, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return keys.PublicKey{}, errors.New("signer public key is not standard base64")
	}
	doc := keys.TrustDocument{
		Version: 1,
		Keys: []keys.TrustKey{{
			KeyID:     keys.KeyID(algorithm, raw),
			Algorithm: algorithm,
			PublicKey: base64.StdEncoding.EncodeToString(raw),
		}},
	}
	encoded, err := json.Marshal(doc)
	if err != nil {
		return keys.PublicKey{}, err
	}
	store, err := keys.ParseTrust(encoded)
	if err != nil {
		return keys.PublicKey{}, err
	}
	key, ok := store.Lookup(doc.Keys[0].KeyID)
	if !ok {
		return keys.PublicKey{}, errors.New("signer public key was not loaded")
	}
	return key, nil
}

func (c ExecConfig) command(op string) []string {
	if c.Protocol == ProtocolJSON {
		return append([]string{}, c.Argv...)
	}
	if op == "pubkey" {
		return append([]string{}, c.PubkeyArgv...)
	}
	return append([]string{}, c.SignArgv...)
}

func checkArgv(argv []string) error {
	if len(argv) == 0 || len(argv) > 16 || argv[0] == "" {
		return errors.New("signer command is empty")
	}
	for _, a := range argv {
		if strings.ContainsRune(a, 0) || strings.ContainsAny(a, "\n\r") {
			return errors.New("signer command contains a control character")
		}
	}
	return nil
}

func runHelper(ctx context.Context, argv []string, in []byte, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = helperEnv()
	cmd.Stdin = bytes.NewReader(in)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitWriter{w: &stdout, n: 1 << 20}
	cmd.Stderr = &limitWriter{w: &stderr, n: 8 << 10}
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("signer process: %s", clip(msg))
	}
	if stdout.Len() == 0 {
		return nil, errors.New("signer process produced no output")
	}
	return stdout.Bytes(), nil
}

func helperEnv() []string {
	path := os.Getenv("PATH")
	if strings.ContainsAny(path, "\n\r\x00") || path == "" {
		path = "/usr/bin:/bin"
	}
	env := []string{"PATH=" + path, "LANG=C"}
	// GORACE only configures the race detector of a Go helper, such as
	// the test binary this package re-executes as a fake signer. The
	// helper still gets no other variable from the parent.
	if v, ok := os.LookupEnv("GORACE"); ok && !strings.ContainsRune(v, 0) {
		env = append(env, "GORACE="+v)
	}
	return env
}

type limitWriter struct {
	w *bytes.Buffer
	n int
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if l.w.Len() >= l.n {
		return len(p), nil
	}
	room := l.n - l.w.Len()
	write := p
	if len(write) > room {
		write = write[:room]
	}
	if _, err := l.w.Write(write); err != nil {
		return 0, err
	}
	return len(p), nil
}

func clip(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 200 {
		return s[:200]
	}
	return s
}
