package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/9uiLe/verlock/internal/keys"
)

func cmdKeygen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	alg := fs.String("alg", "", "ecdsa-p256 or ed25519")
	out := fs.String("out", "", "directory for private.key and public.json")
	fs.Usage = func() {
		fmt.Fprint(stderr, `verlock keygen — write a TEST software key

This is not a Secure Enclave key. The private key is exportable and is
meant for tests and local demos only.

`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *out == "" || (*alg != keys.AlgP256 && *alg != keys.AlgEd25519) {
		fs.Usage()
		return 2
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		fmt.Fprintf(stderr, "verlock: cannot create %s: %v\n", *out, err)
		return 1
	}
	privPath := filepath.Join(*out, "private.key")
	if _, err := os.Lstat(privPath); err == nil {
		fmt.Fprintf(stderr, "verlock: %s already exists\n", privPath)
		return 1
	}
	priv, err := keys.Generate(*alg)
	if err != nil {
		fmt.Fprintf(stderr, "verlock: %v\n", err)
		return 1
	}
	if err := os.WriteFile(privPath, priv.MarshalTestFile(), 0o600); err != nil {
		fmt.Fprintf(stderr, "verlock: %v\n", err)
		return 1
	}
	doc, err := json.MarshalIndent(priv.Document(), "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "verlock: %v\n", err)
		return 1
	}
	doc = append(doc, '\n')
	pubPath := filepath.Join(*out, "public.json")
	if err := os.WriteFile(pubPath, doc, 0o644); err != nil {
		fmt.Fprintf(stderr, "verlock: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "wrote a TEST software key (not a Secure Enclave key)\n  algorithm: %s\n  keyid: %s\n  private: %s\n  public: %s\n",
		priv.Algorithm(), priv.KeyID(), privPath, pubPath)
	return 0
}
