package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/9uiLe/verlock/internal/daemon"
	"github.com/9uiLe/verlock/internal/keys"
	"github.com/9uiLe/verlock/internal/runner"
	"github.com/9uiLe/verlock/internal/signer"
)

const (
	runHead = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	runBase = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	runBlob = "cccccccccccccccccccccccccccccccccccccccc"
)

const runPolicy = `version: 1
failOnEmptyMatch: true
sensitivePaths:
  - ".verlock/**"
profiles:
  app:
    paths: ["**/*.py"]
    checks:
      - id: unit
        adapter: junit-xml/v1
        command: ["./bin/check"]
        timeoutSeconds: 30
        report: reports/junit.xml
        require:
          minExecuted: 1
          maxFailed: 0
          maxErrors: 0
          maxSkipped: 0
`

const checkScript = `#!/bin/sh
if [ -n "$GITHUB_TOKEN" ] || [ -n "$VERLOCK_GITHUB_TOKEN" ]; then
  echo leaked >&2
  exit 9
fi
mkdir -p reports
printf '%s\n' '<testsuite tests="1" failures="0" errors="0" skipped="0"><testcase name="ok"/></testsuite>' > reports/junit.xml
printf 'ok\n'
`

func TestRunVerifyRoundTripAndAttemptLedger(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "super-secret-token")
	t.Setenv("VERLOCK_GITHUB_TOKEN", "")
	srv := fakeGitHub(t, goodTree(t), runHead, runBase)
	defer srv.Close()
	dir := t.TempDir()
	keyDir := filepath.Join(dir, "keys")
	stdout, stderr, code := run(t, "keygen", "--alg", "ecdsa-p256", "--out", keyDir)
	if code != 0 {
		t.Fatalf("keygen %d %s %s", code, stdout, stderr)
	}
	home := filepath.Join(dir, "state")
	out := filepath.Join(dir, "bundle")
	args := []string{
		"run", "--repo", "acme/widget", "--pr", "7",
		"--api", srv.URL, "--key", filepath.Join(keyDir, "private.key"),
		"--home", home, "--real-home", filepath.Join(dir, "realhome"),
		"--out", out, "--seatbelt", "off", "--user", "tester",
	}
	stdout, stderr, code = run(t, args...)
	if code != 0 {
		t.Fatalf("run %d\n%s\n%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "outcome: passed") || !strings.Contains(stdout, "attempts: 1 failures: 0") {
		t.Fatalf("stdout:\n%s", stdout)
	}
	stdout, stderr, code = run(t, "verify",
		"--bundle", out,
		"--policy", writePolicy(t, dir),
		"--trust", filepath.Join(keyDir, "public.json"),
		"--expected-sha", runHead,
		"--expected-base", runBase,
		"--changed-files", writeChanged(t, dir),
		"--format", "json")
	if code != 0 {
		t.Fatalf("verify %d\n%s\n%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, `"ok": true`) || !strings.Contains(stdout, "verified offline") {
		t.Fatalf("verify stdout:\n%s", stdout)
	}
	if !strings.Contains(stdout, `"verdict": "verified-pass"`) {
		t.Fatalf("verdict missing:\n%s", stdout)
	}
	if attempts := signedAttempts(t, out); attempts["count"] != float64(1) || attempts["failures"] != float64(0) {
		t.Fatalf("attempts %#v", attempts)
	}
	assertGitSubject(t, out, "sha256", runHead)

	stdout, stderr, code = run(t, args...)
	if code != 0 {
		t.Fatalf("second run %d\n%s\n%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "attempts: 2 failures: 0") {
		t.Fatalf("stdout:\n%s", stdout)
	}
	got := signedAttempts(t, out)
	if got["count"] != float64(2) {
		t.Fatalf("second attempts %#v", got)
	}
}

func TestRunRejectsEscapingTarball(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("VERLOCK_GITHUB_TOKEN", "")
	outside := filepath.Join(t.TempDir(), "escaped")
	srv := fakeGitHub(t, badTree(t, outside), runHead, runBase)
	defer srv.Close()
	dir := t.TempDir()
	keyDir := filepath.Join(dir, "keys")
	if _, stderr, code := run(t, "keygen", "--alg", "ed25519", "--out", keyDir); code != 0 {
		t.Fatal(stderr)
	}
	_, stderr, code := run(t, "run", "--repo", "acme/widget", "--pr", "7",
		"--api", srv.URL, "--key", filepath.Join(keyDir, "private.key"),
		"--home", filepath.Join(dir, "state"), "--seatbelt", "off")
	if code == 0 {
		t.Fatal("escaping tarball was accepted")
	}
	if !strings.Contains(stderr, "extract") && !strings.Contains(stderr, "escapes") {
		t.Fatalf("stderr %s", stderr)
	}
	if _, err := os.Stat(outside); !os.IsNotExist(err) {
		t.Fatal("tarball wrote outside the workspace")
	}
}

func TestDaemonRejectsUnknownFieldsAndOversize(t *testing.T) {
	dir := t.TempDir()
	key, err := keys.Generate(keys.AlgEd25519)
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "verlock.sock")
	ln, err := daemon.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(sock)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode %v", st.Mode())
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- daemon.Serve(ctx, ln, daemon.Config{
			Base: runner.Config{
				Home:     dir,
				RealHome: dir,
				API:      "http://127.0.0.1:1",
				Signer:   signer.Software{Key: key},
				Seatbelt: "off",
			},
		})
	}()
	assertSocketError(t, sock, `{"repo":"acme/widget","pr":1,"command":"rm"}`, "unknown")
	big := `{"repo":"acme/widget","pr":1,"pad":"` + strings.Repeat("x", daemon.MaxRequest) + `"}`
	assertSocketError(t, sock, big, "4096")
	assertSocketError(t, sock, `{"repo":"acme/widget"}`, "exactly one")
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("daemon did not stop")
	}
}

func assertSocketError(t *testing.T, sock, body, needle string) {
	t.Helper()
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if u, ok := conn.(*net.UnixConn); ok {
		_ = u.CloseWrite()
	}
	var buf bytes.Buffer
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = buf.ReadFrom(conn)
	if !strings.Contains(buf.String(), needle) || strings.Contains(buf.String(), `"ok":true`) {
		shown := body
		if len(shown) > 80 {
			shown = shown[:80]
		}
		t.Fatalf("body %s\nresponse %s", shown, buf.String())
	}
}

func TestSHA1RunDaemonAndVerify(t *testing.T) {
	const (
		head = "0123456789abcdef0123456789abcdef01234567"
		base = "fedcba9876543210fedcba9876543210fedcba98"
	)
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("VERLOCK_GITHUB_TOKEN", "")
	srv := fakeGitHub(t, goodTree(t), head, base)
	defer srv.Close()
	dir := t.TempDir()
	keyDir := filepath.Join(dir, "keys")
	if _, stderr, code := run(t, "keygen", "--alg", "ecdsa-p256", "--out", keyDir); code != 0 {
		t.Fatal(stderr)
	}
	home := filepath.Join(dir, "state")
	out := filepath.Join(dir, "bundle")
	keyPath := filepath.Join(keyDir, "private.key")
	stdout, stderr, code := run(t, "run", "--repo", "acme/widget", "--pr", "7",
		"--api", srv.URL, "--key", keyPath, "--home", home,
		"--real-home", filepath.Join(dir, "realhome"), "--out", out, "--seatbelt", "off")
	if code != 0 {
		t.Fatalf("run %d\n%s\n%s", code, stdout, stderr)
	}
	assertGitSubject(t, out, "sha1", head)
	stdout, stderr, code = run(t, "verify", "--bundle", out,
		"--policy", writePolicy(t, dir), "--trust", filepath.Join(keyDir, "public.json"),
		"--expected-sha", head, "--expected-base", base,
		"--changed-files", writeChanged(t, dir), "--format", "text")
	if code != 0 {
		t.Fatalf("verify %d\n%s\n%s", code, stdout, stderr)
	}

	shaOut := filepath.Join(dir, "sha-bundle")
	stdout, stderr, code = run(t, "run", "--repo", "acme/widget", "--sha", head,
		"--api", srv.URL, "--key", keyPath, "--home", home, "--out", shaOut, "--seatbelt", "off")
	if code != 0 {
		t.Fatalf("run --sha %d\n%s\n%s", code, stdout, stderr)
	}
	assertGitSubject(t, shaOut, "sha1", head)

	_, stderr, code = run(t, "run", "--repo", "acme/widget", "--sha", "ABCDEF"+head[6:], "--api", srv.URL, "--key", keyPath, "--home", home)
	if code != 2 || !strings.Contains(stderr, "40 or 64") {
		t.Fatalf("uppercase sha %d %s", code, stderr)
	}
	_, stderr, code = run(t, "verify", "--bundle", out, "--policy", writePolicy(t, dir),
		"--trust", filepath.Join(keyDir, "public.json"), "--expected-sha", head[:39])
	if code != 2 {
		t.Fatalf("short expected-sha %d %s", code, stderr)
	}

	key, err := keys.ParseTestPrivateKey(mustRead(t, keyPath))
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(home, "verlock.sock")
	ln, err := daemon.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go daemon.Serve(ctx, ln, daemon.Config{Base: runner.Config{
		Home: home, RealHome: filepath.Join(dir, "realhome"), API: srv.URL,
		Signer: signer.Software{Key: key}, Seatbelt: "off",
		OutDir: filepath.Join(dir, "daemon-bundle"),
	}})
	resp := socketCall(t, sock, `{"repo":"acme/widget","sha":"`+head+`"}`)
	if !strings.Contains(resp, `"ok":true`) {
		t.Fatalf("daemon %s", resp)
	}
	var parsed struct {
		BundlePath string `json:"bundlePath"`
	}
	if err := json.Unmarshal([]byte(resp), &parsed); err != nil {
		t.Fatal(err, resp)
	}
	assertGitSubject(t, parsed.BundlePath, "sha1", head)
	if err := os.WriteFile(filepath.Join(dir, "sha-changed.txt"), []byte("src/a.py\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code = run(t, "verify", "--bundle", parsed.BundlePath,
		"--policy", writePolicy(t, dir), "--trust", filepath.Join(keyDir, "public.json"),
		"--expected-sha", head, "--expected-base", base,
		"--changed-files", filepath.Join(dir, "sha-changed.txt"))
	if code != 0 {
		t.Fatalf("daemon verify %d\n%s\n%s", code, stdout, stderr)
	}
	bad := socketCall(t, sock, `{"repo":"acme/widget","sha":"`+head[:39]+`"}`)
	if !strings.Contains(bad, "40 or 64") {
		t.Fatalf("daemon short sha %s", bad)
	}
}

func TestSeatbeltCommands(t *testing.T) {
	stdout, stderr, code := run(t, "seatbelt-profile", "--kind", "ai",
		"--home", "/Users/ada", "--verlock-home", "/Users/ada/.verlock",
		"--socket", "/Users/ada/.verlock/verlock.sock")
	if code != 0 {
		t.Fatalf("%d %s", code, stderr)
	}
	if !strings.Contains(stdout, `(deny file-write-unlink (literal "/Users/ada/.verlock"))`) || !strings.Contains(stdout, "(deny job-creation)") {
		t.Fatal(stdout)
	}
	if runtime.GOOS == "darwin" {
		const want = "ai-exec ok\n"
		stdout, stderr, code = run(t, "ai-exec", "--", "/usr/bin/printf", "%s", want)
		if code != 0 || stdout != want || stderr != "" {
			t.Fatalf("ai-exec exit %d, stdout %q, stderr %q", code, stdout, stderr)
		}
		return
	}
	_, stderr, code = run(t, "ai-exec", "--", "true")
	if code != 2 || !strings.Contains(stderr, "macOS") {
		t.Fatalf("ai-exec %d %s", code, stderr)
	}
}

func fakeGitHub(t *testing.T, tarGz []byte, head, base string) *httptest.Server {
	t.Helper()
	policy := []byte(runPolicy)
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/acme/widget/pulls/7/files", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"filename":"src/a.py","status":"modified","previous_filename":"src/old.py"}]`))
	})
	mux.HandleFunc("/repos/acme/widget/pulls/7", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"number":7,"head":{"sha":"` + head + `"},"base":{"sha":"` + base + `"}}`))
	})
	mux.HandleFunc("/repos/acme/widget/commits/", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/"+head) {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"sha":"` + head + `"}`))
	})
	mux.HandleFunc("/repos/acme/widget/compare/", func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "main..."+head) {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"base_commit":{"sha":"` + base + `"},"files":[{"filename":"src/a.py","status":"modified"}]}`))
	})
	mux.HandleFunc("/repos/acme/widget/contents/.verlock/policy.yaml", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("ref") != "main" {
			http.Error(w, "missing ref", 400)
			return
		}
		enc := base64.StdEncoding.EncodeToString(policy)
		_, _ = w.Write([]byte(`{"type":"file","encoding":"base64","size":` + itoa(len(policy)) + `,"sha":"` + runBlob + `","content":"` + enc + `"}`))
	})
	mux.HandleFunc("/repos/acme/widget/tarball/", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/"+head) {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write(tarGz)
	})
	mux.HandleFunc("/repos/acme/widget", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"default_branch":"main","full_name":"acme/widget"}`))
	})
	return httptest.NewServer(mux)
}

func goodTree(t *testing.T) []byte {
	t.Helper()
	return packTar(t,
		tarEnt{"acme-widget-aaaaaaaa/", tar.TypeDir, nil, 0o755},
		tarEnt{"acme-widget-aaaaaaaa/bin/check", tar.TypeReg, []byte(checkScript), 0o755},
		tarEnt{"acme-widget-aaaaaaaa/src/a.py", tar.TypeReg, []byte("print(1)\n"), 0o644},
	)
}

func badTree(t *testing.T, outside string) []byte {
	t.Helper()
	return packTar(t, tarEnt{"../" + filepath.Base(outside), tar.TypeReg, []byte("nope"), 0o644})
}

type tarEnt struct {
	name string
	kind byte
	body []byte
	mode int64
}

func packTar(t *testing.T, ents ...tarEnt) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range ents {
		hdr := &tar.Header{Name: e.name, Mode: e.mode, Typeflag: e.kind, Size: int64(len(e.body))}
		if e.kind == tar.TypeDir {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func writePolicy(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(path, []byte(runPolicy), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeChanged(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "changed.txt")
	if err := os.WriteFile(path, []byte("src/a.py\nsrc/old.py\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func signedAttempts(t *testing.T, bundle string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(bundle, "attestation.json"))
	if err != nil {
		t.Fatal(err)
	}
	var env struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(b, &env); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		Predicate struct {
			Attempts map[string]any `json:"attempts"`
			Policy   struct {
				Blob string `json:"blobSHA"`
			} `json:"policy"`
		} `json:"predicate"`
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if st.Predicate.Policy.Blob != runBlob {
		t.Fatalf("blob %s", st.Predicate.Policy.Blob)
	}
	return st.Predicate.Attempts
}

func assertGitSubject(t *testing.T, bundle, alg, head string) {
	t.Helper()
	raw := payloadOf(t, bundle)
	var st struct {
		Subject []struct {
			Name   string            `json:"name"`
			Digest map[string]string `json:"digest"`
		} `json:"subject"`
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if len(st.Subject) == 0 || st.Subject[0].Name != "gitCommit" || st.Subject[0].Digest[alg] != head {
		t.Fatalf("subject[0] %+v", st.Subject)
	}
	if alg == "sha1" && st.Subject[0].Digest["sha256"] != "" {
		t.Fatalf("sha1 subject also has sha256: %+v", st.Subject[0].Digest)
	}
	if alg == "sha256" && st.Subject[0].Digest["sha1"] != "" {
		t.Fatalf("sha256 subject also has sha1: %+v", st.Subject[0].Digest)
	}
}

func payloadOf(t *testing.T, bundle string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(bundle, "attestation.json"))
	if err != nil {
		t.Fatal(err)
	}
	var env struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(b, &env); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func socketCall(t *testing.T, sock, body string) string {
	t.Helper()
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if u, ok := conn.(*net.UnixConn); ok {
		_ = u.CloseWrite()
	}
	var buf bytes.Buffer
	conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	_, _ = buf.ReadFrom(conn)
	return buf.String()
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func itoa(n int) string {
	return strconvItoa(n)
}

func strconvItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [16]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
