package signer

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"testing"
	"time"

	"github.com/9uiLe/verlock/internal/dsse"
	"github.com/9uiLe/verlock/internal/keys"
)

func TestMain(m *testing.M) {
	for _, arg := range os.Args[1:] {
		if arg == "--verlock-helper" {
			helperMain()
			return
		}
	}
	os.Exit(m.Run())
}

func TestExecJSONAndRawProtocols(t *testing.T) {
	key, err := keys.Generate(keys.AlgP256)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := t.TempDir() + "/private.key"
	if err := os.WriteFile(keyPath, key.MarshalTestFile(), 0o600); err != nil {
		t.Fatal(err)
	}
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	base := []string{bin, "--verlock-helper", "--key-file", keyPath}
	for _, protocol := range []string{ProtocolJSON, ProtocolRaw} {
		t.Run(protocol, func(t *testing.T) {
			cfg := ExecConfig{Protocol: protocol, Timeout: 10 * time.Second}
			if protocol == ProtocolJSON {
				cfg.Argv = base
			} else {
				cfg.SignArgv = append(append([]string{}, base...), "--raw-sign")
				cfg.PubkeyArgv = append(append([]string{}, base...), "--raw-pub")
			}
			ctx := context.Background()
			s, err := NewExec(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			if s.KeyID() != key.KeyID() {
				t.Fatalf("keyid %s want %s", s.KeyID(), key.KeyID())
			}
			pae := dsse.PAE(dsse.PayloadTypeInToto, []byte(`{"hello":"verlock"}`))
			sig, err := s.Sign(ctx, pae)
			if err != nil {
				t.Fatal(err)
			}
			if !key.Public().Verify(pae, sig) {
				t.Fatal("signature did not verify")
			}
		})
	}
}

func helperMain() {
	keyPath := ""
	rawSign := false
	rawPub := false
	for i := 1; i < len(os.Args); i++ {
		switch os.Args[i] {
		case "--key-file":
			i++
			if i < len(os.Args) {
				keyPath = os.Args[i]
			}
		case "--raw-sign":
			rawSign = true
		case "--raw-pub":
			rawPub = true
		}
	}
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		os.Stderr.WriteString(err.Error())
		os.Exit(1)
	}
	key, err := keys.ParseTestPrivateKey(raw)
	if err != nil {
		os.Stderr.WriteString(err.Error())
		os.Exit(1)
	}
	if rawPub {
		doc, _ := json.Marshal(key.Document())
		os.Stdout.Write(append(doc, '\n'))
		os.Exit(0)
	}
	in, _ := io.ReadAll(os.Stdin)
	var pae []byte
	if rawSign {
		pae = in
	} else {
		var req struct {
			Op  string `json:"op"`
			PAE string `json:"pae"`
		}
		if err := json.Unmarshal(in, &req); err != nil {
			os.Stderr.WriteString(err.Error())
			os.Exit(1)
		}
		if req.Op == "pubkey" {
			doc, _ := json.Marshal(map[string]string{
				"algorithm": key.Algorithm(),
				"publicKey": base64.StdEncoding.EncodeToString(key.Public().Raw),
			})
			os.Stdout.Write(doc)
			os.Exit(0)
		}
		pae, err = base64.StdEncoding.Strict().DecodeString(req.PAE)
		if err != nil {
			os.Stderr.WriteString(err.Error())
			os.Exit(1)
		}
	}
	sig, err := key.Sign(pae)
	if err != nil {
		os.Stderr.WriteString(err.Error())
		os.Exit(1)
	}
	out := base64.StdEncoding.EncodeToString(sig)
	if rawSign {
		os.Stdout.WriteString(out + "\n")
		os.Exit(0)
	}
	doc, _ := json.Marshal(map[string]string{"signature": out})
	os.Stdout.Write(doc)
	os.Exit(0)
}
