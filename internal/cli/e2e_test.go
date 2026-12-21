package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/9uiLe/verlock/internal/attest"
	"github.com/9uiLe/verlock/internal/canonjson"
	"github.com/9uiLe/verlock/internal/dsse"
	"github.com/9uiLe/verlock/internal/keys"
	"github.com/9uiLe/verlock/internal/policy"
	"github.com/9uiLe/verlock/internal/reason"
)

const (
	commitSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	baseSHA   = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
)

var (
	runStart  = time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	runFinish = runStart.Add(time.Minute)
	verifyNow = runFinish.Add(time.Second).Format(time.RFC3339)
)

const policyYAML = `
version: 1
profiles:
  python:
    paths: ["**/*.py"]
    checks:
      - id: unit
        adapter: junit-xml/v1
        command: ["pytest", "-q"]
        timeoutSeconds: 60
        report: reports/junit.xml
        require:
          minExecuted: 1
          maxFailed: 0
          maxErrors: 0
          maxSkipped: 0
      - id: lint
        adapter: ruff-json/v1
        command: ["ruff", "check", "."]
        timeoutSeconds: 30
        report: reports/ruff.json
        require:
          maxViolations: 0
  web:
    paths: ["web/**"]
    checks:
      - id: build
        adapter: exit-code/v1
        command: ["npm", "run", "build"]
        timeoutSeconds: 60
`

func TestCLIKeygenSignVerifyBinary(t *testing.T) {
	for _, alg := range []string{"ecdsa-p256", "ed25519"} {
		t.Run(alg, func(t *testing.T) {
			dir := t.TempDir()
			keyDir := filepath.Join(dir, "keys")
			stdout, stderr, code := run(t, "keygen", "--alg", alg, "--out", keyDir)
			if code != 0 {
				t.Fatalf("keygen %d %s %s", code, stdout, stderr)
			}
			if !strings.Contains(stdout, "not a Secure Enclave key") {
				t.Fatal(stdout)
			}
			pol := filepath.Join(dir, "policy.yaml")
			os.WriteFile(pol, []byte(policyYAML), 0o644)
			junit := filepath.Join(dir, "junit.xml")
			os.WriteFile(junit, []byte(`<testsuite tests="1" failures="0" errors="0" skipped="0"><testcase name="ok"/></testsuite>`), 0o644)
			ruff := filepath.Join(dir, "ruff.json")
			os.WriteFile(ruff, []byte("[]\n"), 0o644)
			empty := filepath.Join(dir, "empty.txt")
			os.WriteFile(empty, nil, 0o644)
			outLog := filepath.Join(dir, "out.txt")
			os.WriteFile(outLog, []byte("ok\n"), 0o644)
			runPath := filepath.Join(dir, "run.json")
			writeJSON(t, runPath, map[string]any{
				"commitSHA": commitSHA, "baseSHA": baseSHA,
				"startedAt": runStart.Format(time.RFC3339), "finishedAt": runFinish.Format(time.RFC3339),
				"checks": []map[string]any{
					checkJSON("python/unit", "normal", 0, junit, outLog, empty),
					checkJSON("python/lint", "normal", 0, ruff, outLog, empty),
				},
			})
			changed := filepath.Join(dir, "changed.txt")
			os.WriteFile(changed, []byte("M\tsrc/a.py\n"), 0o644)
			bundle := filepath.Join(dir, "bundle")
			stdout, stderr, code = run(t, "sign", "--key", filepath.Join(keyDir, "private.key"),
				"--policy", pol, "--run", runPath, "--changed-files", changed, "--out", bundle)
			if code != 0 {
				t.Fatalf("sign %d %s %s", code, stdout, stderr)
			}
			if !strings.Contains(stdout, "not a Secure Enclave signature") {
				t.Fatal(stdout)
			}
			stdout, stderr, code = run(t, "verify", "--bundle", bundle, "--policy", pol,
				"--trust", filepath.Join(keyDir, "public.json"),
				"--expected-sha", commitSHA, "--expected-base", baseSHA,
				"--changed-files", changed, "--now", verifyNow, "--format", "json")
			if code != 0 {
				t.Fatalf("verify %d %s %s", code, stdout, stderr)
			}
			var rep map[string]any
			if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
				t.Fatal(err, stdout)
			}
			if rep["ok"] != true {
				t.Fatalf("report %+v", rep)
			}
			notice, _ := rep["notice"].(string)
			if !strings.Contains(notice, "verified offline") || !strings.Contains(notice, "were not queried") {
				t.Fatal(notice)
			}
		})
	}
}

func TestBuiltBinaryVerify(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "verlock")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/verlock")
	cmd.Dir = filepath.Join("..", "..")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	out, err := exec.Command(bin, "version").CombinedOutput()
	if err != nil || !bytes.Contains(out, []byte("verlock 0.1.0")) {
		t.Fatalf("version: %v %s", err, out)
	}
	w := newWorld(t, keys.AlgEd25519, policyYAML)
	changed := []byte("A\tsrc/a.py\n")
	dir := w.bundle(t, changed, nil,
		obs("python/unit", []byte(`<testsuite tests="1" failures="0" errors="0" skipped="0"><testcase name="ok"/></testsuite>`)),
		obs("python/lint", []byte("[]")))
	verify := exec.Command(bin, "verify",
		"--bundle", dir,
		"--policy", w.policy,
		"--trust", w.trust,
		"--expected-sha", commitSHA,
		"--changed-files", w.changedFile(t, changed),
		"--now", verifyNow,
		"--format", "text")
	var stdout, stderr bytes.Buffer
	verify.Stdout = &stdout
	verify.Stderr = &stderr
	if err := verify.Run(); err != nil {
		t.Fatalf("verify: %v\n%s\n%s", err, stdout.String(), stderr.String())
	}
	if !bytes.Contains(stdout.Bytes(), []byte("were not queried")) || !bytes.Contains(stderr.Bytes(), []byte("verlock: pass")) {
		t.Fatalf("stdout:\n%s\nstderr:\n%s", stdout.String(), stderr.String())
	}
}

func TestVerifyRejectsAdversarialBundles(t *testing.T) {
	w := newWorld(t, keys.AlgEd25519, policyYAML)
	changed := []byte("A\tsrc/a.py\n")
	passJUnit := []byte(`<testsuite tests="1" failures="0" errors="0" skipped="0"><testcase name="ok"/></testsuite>`)
	ruffOK := []byte("[]")

	t.Run("pass", func(t *testing.T) {
		dir := w.bundle(t, changed, nil, obs("python/unit", passJUnit), obs("python/lint", ruffOK))
		stdout, _, code := w.verify(t, dir, changed, "text")
		if code != 0 || !strings.Contains(stdout, "verlock: pass") || !strings.Contains(stdout, "were not queried") {
			t.Fatalf("code %d\n%s", code, stdout)
		}
	})

	t.Run("zero tests", func(t *testing.T) {
		xml := []byte(`<testsuite tests="0" failures="0" errors="0" skipped="0"/>`)
		dir := w.bundle(t, changed, nil, obs("python/unit", xml), obs("python/lint", ruffOK))
		assertFail(t, w, dir, changed, reason.JUnitMinExecuted)
	})

	t.Run("all skipped", func(t *testing.T) {
		xml := []byte(`<testsuite tests="1" failures="0" errors="0" skipped="1"><testcase name="s"><skipped/></testcase></testsuite>`)
		dir := w.bundle(t, changed, nil, obs("python/unit", xml), obs("python/lint", ruffOK))
		stdout, _, code := w.verify(t, dir, changed, "text")
		if code == 0 || !strings.Contains(stdout, reason.JUnitMinExecuted) || !strings.Contains(stdout, reason.JUnitMaxSkipped) {
			t.Fatalf("code %d\n%s", code, stdout)
		}
	})

	t.Run("malformed xml", func(t *testing.T) {
		dir := w.bundle(t, changed, nil, obs("python/unit", []byte(`<testsuite><testcase name="a"></testsuite>`)), obs("python/lint", ruffOK))
		assertFail(t, w, dir, changed, reason.JUnitParse)
	})

	t.Run("xxe", func(t *testing.T) {
		secret := filepath.Join(t.TempDir(), "secret")
		os.WriteFile(secret, []byte("VERLOCK_XXE_SENTINEL_9f3a"), 0o644)
		xml := []byte(`<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file://` + secret + `">]><testsuite tests="1"><testcase name="t">&xxe;</testcase></testsuite>`)
		dir := w.bundle(t, changed, nil, obs("python/unit", xml), obs("python/lint", ruffOK))
		stdout, _, code := w.verify(t, dir, changed, "text")
		if code == 0 || !strings.Contains(stdout, reason.JUnitXXE) || strings.Contains(stdout, "VERLOCK_XXE_SENTINEL_9f3a") {
			t.Fatalf("code %d\n%s", code, stdout)
		}
	})

	t.Run("attribute mismatch", func(t *testing.T) {
		xml := []byte(`<testsuite tests="2" failures="0" errors="0" skipped="0"><testcase name="only"/></testsuite>`)
		dir := w.bundle(t, changed, nil, obs("python/unit", xml), obs("python/lint", ruffOK))
		assertFail(t, w, dir, changed, reason.JUnitAttr)
	})

	t.Run("duplicate test id", func(t *testing.T) {
		xml := []byte(`<testsuite tests="2" failures="0" errors="0" skipped="0"><testcase classname="A" name="t"/><testcase classname="A" name="t"/></testsuite>`)
		dir := w.bundle(t, changed, nil, obs("python/unit", xml), obs("python/lint", ruffOK))
		assertFail(t, w, dir, changed, reason.JUnitDup)
	})

	t.Run("ruff empty file", func(t *testing.T) {
		dir := w.bundle(t, changed, nil, obs("python/unit", passJUnit), obs("python/lint", []byte(" \n")))
		assertFail(t, w, dir, changed, reason.RuffEmpty)
	})

	t.Run("ruff empty array", func(t *testing.T) {
		dir := w.bundle(t, changed, nil, obs("python/unit", passJUnit), obs("python/lint", []byte("[]")))
		if _, _, code := w.verify(t, dir, changed, "text"); code != 0 {
			t.Fatal("valid empty ruff array should pass")
		}
	})

	t.Run("byte tamper", func(t *testing.T) {
		dir := w.bundle(t, changed, nil, obs("python/unit", passJUnit), obs("python/lint", ruffOK))
		path := filepath.Join(dir, "artifacts", "checks", "python", "unit", "report")
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		b[0] ^= 0x01
		os.WriteFile(path, b, 0o644)
		assertFail(t, w, dir, changed, reason.ArtifactDigest)
	})

	t.Run("missing report", func(t *testing.T) {
		dir := w.bundle(t, changed, nil, obs("python/unit", passJUnit), obs("python/lint", ruffOK))
		if err := os.Remove(filepath.Join(dir, "artifacts", "checks", "python", "lint", "report")); err != nil {
			t.Fatal(err)
		}
		assertFail(t, w, dir, changed, reason.ArtifactMissing)
	})

	t.Run("substituted signature", func(t *testing.T) {
		dir := w.bundle(t, changed, nil, obs("python/unit", passJUnit), obs("python/lint", ruffOK))
		other, err := keys.Generate(keys.AlgEd25519)
		if err != nil {
			t.Fatal(err)
		}
		env := readEnvelope(t, dir)
		otherEnv, err := dsse.Sign(dsse.PayloadTypeInToto, mustDecode(t, env.Payload), other)
		if err != nil {
			t.Fatal(err)
		}
		env.Signatures[0].Sig = otherEnv.Signatures[0].Sig
		writeEnvelope(t, dir, env)
		assertFail(t, w, dir, changed, reason.SignatureInvalid)
	})

	t.Run("unknown key", func(t *testing.T) {
		other, _ := keys.Generate(keys.AlgEd25519)
		dir := t.TempDir()
		st, files, err := attest.Build(w.input(obs("python/unit", passJUnit), obs("python/lint", ruffOK)))
		if err != nil {
			t.Fatal(err)
		}
		env, _, err := attest.SignStatement(st, other)
		if err != nil {
			t.Fatal(err)
		}
		if err := attest.WriteBundle(dir, env, files); err != nil {
			t.Fatal(err)
		}
		assertFail(t, w, dir, changed, reason.UnknownKey)
	})

	t.Run("duplicate json key", func(t *testing.T) {
		dir := t.TempDir()
		payload := []byte(`{"_type":"https://in-toto.io/Statement/v1","_type":"nope"}`)
		env, err := dsse.Sign(dsse.PayloadTypeInToto, payload, w.key)
		if err != nil {
			t.Fatal(err)
		}
		if err := attest.WriteBundle(dir, env, map[string][]byte{}); err != nil {
			t.Fatal(err)
		}
		assertFail(t, w, dir, changed, reason.DuplicateJSONKey)
	})

	t.Run("wrong commit", func(t *testing.T) {
		dir := w.bundle(t, changed, nil, obs("python/unit", passJUnit), obs("python/lint", ruffOK))
		stdout, _, code := w.verifySHA(t, dir, changed, strings.Repeat("ab", 32))
		if code == 0 || !strings.Contains(stdout, reason.CommitSHA) {
			t.Fatalf("code %d\n%s", code, stdout)
		}
	})

	t.Run("wrong policy digest", func(t *testing.T) {
		dir := w.bundle(t, changed, nil, obs("python/unit", passJUnit), obs("python/lint", ruffOK))
		tweaked := strings.Replace(policyYAML, "timeoutSeconds: 60", "timeoutSeconds: 61", 1)
		pol := filepath.Join(t.TempDir(), "policy.yaml")
		os.WriteFile(pol, []byte(tweaked), 0o644)
		stdout, _, code := run(t, "verify", "--bundle", dir, "--policy", pol, "--trust", w.trust,
			"--expected-sha", commitSHA, "--changed-files", w.changedFile(t, changed), "--now", verifyNow)
		if code == 0 || !strings.Contains(stdout, reason.PolicyDigest) {
			t.Fatalf("code %d\n%s", code, stdout)
		}
	})

	t.Run("tampered command", func(t *testing.T) {
		dir := w.bundle(t, changed, func(st *attest.Statement) {
			st.Predicate.Checks[0].CommandString = "pytest --evil"
		}, obs("python/unit", passJUnit), obs("python/lint", ruffOK))
		assertFail(t, w, dir, changed, reason.CommandMismatch)
	})

	t.Run("missing check", func(t *testing.T) {
		dir := w.bundle(t, changed, nil, obs("python/unit", passJUnit))
		assertFail(t, w, dir, changed, reason.MissingCheck)
	})

	t.Run("extra check", func(t *testing.T) {
		py := []byte("A\tsrc/a.py\n")
		dir := w.bundle(t, py, nil, obs("python/unit", passJUnit), obs("python/lint", ruffOK), obsExit("web/build"))
		assertFail(t, w, dir, py, reason.ExtraCheck)
	})

	t.Run("size mismatch", func(t *testing.T) {
		dir := w.bundle(t, changed, func(st *attest.Statement) {
			for i := range st.Predicate.Checks {
				for j := range st.Predicate.Checks[i].Artifacts {
					if st.Predicate.Checks[i].Artifacts[j].Role == "stdout" {
						st.Predicate.Checks[i].Artifacts[j].Size++
					}
				}
			}
		}, obs("python/unit", passJUnit), obs("python/lint", ruffOK))
		assertFail(t, w, dir, changed, reason.ArtifactSize)
	})

	t.Run("sensitive paths", func(t *testing.T) {
		files := []byte("M\tsrc/a.py\nM\t.github/workflows/ci.yml\nA\tApp/project.pbxproj\n")
		dir := w.bundle(t, files, nil, obs("python/unit", passJUnit), obs("python/lint", ruffOK))
		stdout, _, code := w.verify(t, dir, files, "markdown")
		if code != 0 {
			t.Fatalf("sensitive paths must not fail verification by themselves\n%s", stdout)
		}
		if !strings.Contains(stdout, "Human review required") || !strings.Contains(stdout, ".github/workflows/ci.yml") || !strings.Contains(stdout, "project.pbxproj") {
			t.Fatal(stdout)
		}
	})

	t.Run("markdown escape", func(t *testing.T) {
		xml := []byte(`<testsuite tests="1" failures="1" errors="0" skipped="0"><testcase classname="c" name="&lt;script&gt;alert(1)&lt;/script&gt;"><failure message="[click](https://evil.example) bad"/></testcase></testsuite>`)
		dir := w.bundle(t, changed, nil, obs("python/unit", xml), obs("python/lint", ruffOK))
		stdout, _, code := w.verify(t, dir, changed, "markdown")
		if code == 0 {
			t.Fatal("expected failure")
		}
		if strings.Contains(stdout, "<script>") || strings.Contains(stdout, "](https://evil.example)") {
			t.Fatal(stdout)
		}
		if !strings.Contains(stdout, "&lt;script&gt;") {
			t.Fatal(stdout)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		o := obs("python/unit", passJUnit)
		o.Termination = "timeout"
		o.ExitCode = -1
		l := obs("python/lint", ruffOK)
		l.Termination = "timeout"
		l.ExitCode = -1
		dir := w.bundle(t, changed, nil, o, l)
		assertFail(t, w, dir, changed, reason.Termination)
	})

	t.Run("expired", func(t *testing.T) {
		dir := w.bundle(t, changed, nil, obs("python/unit", passJUnit), obs("python/lint", ruffOK))
		late := runFinish.Add(31 * time.Minute).Format(time.RFC3339)
		stdout, _, code := run(t, "verify", "--bundle", dir, "--policy", w.policy, "--trust", w.trust,
			"--expected-sha", commitSHA, "--changed-files", w.changedFile(t, changed), "--now", late)
		if code == 0 || !strings.Contains(stdout, reason.Expired) {
			t.Fatalf("code %d\n%s", code, stdout)
		}
	})

	t.Run("future finishedAt", func(t *testing.T) {
		dir := w.bundle(t, changed, func(st *attest.Statement) {
			finish := runFinish.Add(10 * 24 * time.Hour)
			st.Predicate.Timestamps.FinishedAt = attest.FormatTime(finish)
			st.Predicate.Timestamps.ExpiresAt = attest.FormatTime(finish.Add(attest.MaxValidity))
		}, obs("python/unit", passJUnit), obs("python/lint", ruffOK))
		stdout, _, code := w.verify(t, dir, changed, "text")
		if code == 0 || !strings.Contains(stdout, reason.MetadataInvalid) || !strings.Contains(stdout, "finishedAt is too far in the future") {
			t.Fatalf("code %d\n%s", code, stdout)
		}
	})

	t.Run("p256 pass", func(t *testing.T) {
		p := newWorld(t, keys.AlgP256, policyYAML)
		dir := p.bundle(t, changed, nil, obs("python/unit", passJUnit), obs("python/lint", ruffOK))
		if _, _, code := p.verify(t, dir, changed, "json"); code != 0 {
			t.Fatal(code)
		}
	})
}

type world struct {
	policy string
	trust  string
	key    *keys.PrivateKey
}

func newWorld(t *testing.T, alg, policyYAML string) *world {
	t.Helper()
	dir := t.TempDir()
	key, err := keys.Generate(alg)
	if err != nil {
		t.Fatal(err)
	}
	pol := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(pol, []byte(policyYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	raw, err := canonjson.Marshal(key.Document())
	if err != nil {
		t.Fatal(err)
	}
	trust := filepath.Join(dir, "trust.json")
	if err := os.WriteFile(trust, append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	return &world{policy: pol, trust: trust, key: key}
}

func (w *world) input(list ...attest.Observation) attest.SignInput {
	return attest.SignInput{
		Policy:       mustPolicy(w.policy),
		CommitSHA:    commitSHA,
		BaseSHA:      baseSHA,
		StartedAt:    runStart,
		FinishedAt:   runFinish,
		Observations: list,
	}
}

func (w *world) bundle(t *testing.T, changed []byte, mutate func(*attest.Statement), list ...attest.Observation) string {
	t.Helper()
	st, files, err := attest.Build(w.input(list...))
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(&st)
	}
	env, _, err := attest.SignStatement(st, w.key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := attest.WriteBundle(dir, env, files); err != nil {
		t.Fatal(err)
	}
	return dir
}

func (w *world) changedFile(t *testing.T, body []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "changed.txt")
	if err := os.WriteFile(path, body, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func (w *world) verify(t *testing.T, bundle string, changed []byte, format string) (string, string, int) {
	t.Helper()
	return w.verifySHA(t, bundle, changed, commitSHA, format)
}

func (w *world) verifySHA(t *testing.T, bundle string, changed []byte, sha string, format ...string) (string, string, int) {
	t.Helper()
	form := "text"
	if len(format) > 0 && format[0] != "" {
		form = format[0]
	}
	return run(t, "verify", "--bundle", bundle, "--policy", w.policy, "--trust", w.trust,
		"--expected-sha", sha, "--changed-files", w.changedFile(t, changed),
		"--now", verifyNow, "--format", form)
}

func assertFail(t *testing.T, w *world, bundle string, changed []byte, code string) {
	t.Helper()
	stdout, stderr, exit := w.verify(t, bundle, changed, "text")
	if exit == 0 || !strings.Contains(stdout, code) {
		t.Fatalf("want %s, exit %d\n%s\n%s", code, exit, stdout, stderr)
	}
}

func obs(id string, report []byte) attest.Observation {
	return attest.Observation{
		ID: id, Termination: "normal", ExitCode: 0,
		StartedAt: runStart, FinishedAt: runFinish,
		Stdout: []byte("out"), Stderr: []byte{},
		Report: report, HasReport: true,
	}
}

func obsExit(id string) attest.Observation {
	return attest.Observation{
		ID: id, Termination: "normal", ExitCode: 0,
		StartedAt: runStart, FinishedAt: runFinish,
		Stdout: []byte("built"), Stderr: []byte{},
	}
}

func checkJSON(id, term string, exit int, report, stdout, stderr string) map[string]any {
	return map[string]any{
		"id": id, "termination": term, "exitCode": exit,
		"startedAt": runStart.Format(time.RFC3339), "finishedAt": runFinish.Format(time.RFC3339),
		"stdout": stdout, "stderr": stderr, "report": report,
	}
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readEnvelope(t *testing.T, dir string) dsse.Envelope {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "attestation.json"))
	if err != nil {
		t.Fatal(err)
	}
	var env dsse.Envelope
	if err := json.Unmarshal(b, &env); err != nil {
		t.Fatal(err)
	}
	return env
}

func writeEnvelope(t *testing.T, dir string, env dsse.Envelope) {
	t.Helper()
	b, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "attestation.json"), append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func mustDecode(t *testing.T, b64 string) []byte {
	t.Helper()
	dec, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatal(err)
	}
	return dec
}

func mustPolicy(path string) policy.VerifiedPolicy {
	b, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	p, err := policy.Parse(b)
	if err != nil {
		panic(err)
	}
	return p
}

func run(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Main(args, &out, &errb)
	return out.String(), errb.String(), code
}
