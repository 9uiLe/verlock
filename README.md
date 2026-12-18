# Verlock

Verlock lets a developer run tests on their own Mac, then gives a pull request a signed attestation that a lightweight Linux GitHub Actions job can check on its own. The job does not re-run the suite. It checks the signature, the policy, the commit, and the report bytes, and it prints a pass or fail a reviewer can read.

There is no always-on verification server. GitHub Actions is the verifier.

This repository is Step 1: the policy format, the attestation bundle, and the Go verifier. The Mac runner (Secure Enclave signing and Seatbelt limits) is Step 2 and is not in this tree yet.

## What a pass means

`verlock verify` accepts a bundle only when all of the following are true:

- The DSSE signature matches a key in the trust file the verifier was given.
- The signed payload is an in-toto Statement v1 with Verlock's predicate, and the JSON has no duplicate keys.
- The policy digest, commit SHA, base SHA, resolved command strings, and artifact sizes and SHA-256 digests match.
- Every check required by the changed files is present, and no extra check is present.
- Each check terminated normally with the exit code the policy requires (0 unless the policy says otherwise).
- The report adapters, re-reading the artifact bytes, meet the policy thresholds. A pass/fail flag inside the bundle is never consulted.

The command always says that it did not query GitHub. A pass does not mean the pull request is mergeable, that the head is still current, or that the base branch has not moved.

## What Verlock does not guarantee

Verlock is not a 100% guarantee against adversarial tampering on a shared same-UID developer machine.

A person or agent who can already run as the developer can still:

- Interfere with shared device services such as CoreSimulator or ADB.
- Hollow out pull-request build scripts or test code before the signed process reads them, so the report describes a different program than the one a reviewer thinks ran.
- If they can use the signing key, lie about process termination. Step 1's `verlock keygen` / `verlock sign` keys are exportable software keys for tests. They are not a production boundary.

Random spot-check CI, and full CI for high-risk or release changes, are outside Verlock. Each repository operator decides when those run. Verlock does not replace them.

Other limits, by design:

- The verifier trusts the policy file and trust file it is given. A workflow must pass the copies from the protected base branch. A pull request that edits `.verlock/` or CI config is reported as needing human review; it is not, by itself, a failed signature check.
- Exit status is a signed observation. Report contents (JUnit, Ruff JSON) are evaluated again on the verifier. `exit-code/v1` does not prove that any test ran.
- The check is about one head commit and one base commit. It does not attest a merge commit, and it expires 30 minutes after the run finishes.

## Architecture

```mermaid
flowchart LR
  mac["Developer Mac: tests run locally"] --> bundle["Signed attestation bundle"]
  bundle --> pr["Pull request"]
  pr --> gha["GitHub Actions, lightweight Linux"]
  base["Base branch policy and trusted-keys.json"] --> gha
  gha --> summary["Job summary: pass or fail"]
```

Step 2, not implemented here, is the Mac half: a non-exportable P-256 key in the Secure Enclave, bound to a Hardened Runtime `verlock` binary, plus lightweight macOS Seatbelt rules around AI agents and test processes. The signature encoding below is the one that helper must produce. The Linux verifier in this repository already checks that encoding.

## Verify a bundle

```bash
verlock verify \
  --bundle verlock-bundle \
  --policy /tmp/base-policy.yaml \
  --trust /tmp/base-trusted-keys.json \
  --expected-sha "$HEAD_SHA" \
  --expected-base "$BASE_SHA" \
  --changed-files changed.txt \
  --format markdown
```

Exit 0 means the bundle passed. Exit 1 means it failed; the report names reason codes. Exit 2 means the flags were wrong.

`--format markdown` is meant for a GitHub Actions job summary. Test names and failure messages are escaped. `--format json` is the same result for machines. `--now` overrides the clock for tests; do not set it in CI.

`--changed-files` is a file list, `git diff --name-status`, or the NUL-separated `-z` form. Renames contribute both paths. Deletions contribute the old path. Without this flag the command still checks the signature and each included check, and it says that profile selection was not evaluated.

Take `--policy` and `--trust` from the base branch, not from the pull request head.

The full schema, digest, adapters, and reason codes are in [docs/spec.md](docs/spec.md). [`examples/policy.yaml`](examples/policy.yaml) is a valid policy.

## Test keys and fixture bundles

`verlock keygen` and `verlock sign` exist so tests and demos can mint a bundle. They write an exportable software key. The files say they are not Secure Enclave keys. `sign` does not run the tests; it packages a run record and the files you point it at.

```bash
verlock keygen --alg ecdsa-p256 --out .verlock/test-keys
verlock sign \
  --key .verlock/test-keys/private.key \
  --policy .verlock/policy.yaml \
  --run run.json \
  --changed-files changed.txt \
  --out verlock-bundle
```

`run.json` names each check by its qualified id (`python/unit`), the termination (`normal`, `timeout`, `signal`, or `start-failure`), the exit code, and paths to stdout, stderr, and, when the adapter needs one, the report. See the spec for the fields.

Production Mac keys are Step 2. Do not register a `keygen` private key as a repository trust key for real pull requests.

## Development

Development tools are installed with Nix. From the repository root:

```bash
nix develop
```

`flake.nix` provides `devShells.default` for `aarch64-darwin`, `x86_64-darwin`, `x86_64-linux`, and `aarch64-linux`. The shell includes Go, `golangci-lint`, `gopls`, `gotools`, `govulncheck`, and `git`. `flake.lock` pins nixpkgs `nixos-26.05`, the newest stable branch that still builds `x86_64-darwin` along with the other three systems. Both flake files are default sensitive paths: a pull request that edits them is reported as needing human review.

Inside the shell:

```bash
go vet ./...
go test -race ./...
govulncheck ./...
```

`go.mod` asks for Go 1.26.10, the same toolchain as this nixpkgs pin, so `encoding/xml` and `crypto/ecdsa` include the fixes that older Go 1.22 releases lack. GitHub Actions installs that version and runs `govulncheck` v1.11.0. The only module dependency of the verifier is `gopkg.in/yaml.v3` v3.0.1 (MIT and Apache-2.0), which is the current release; see `NOTICE` and `THIRD_PARTY/yaml.v3/LICENSE`. DSSE and both signature algorithms use the Go standard library so P-256 signatures stay in raw R||S form.

Vulnerability reports go to the process in [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
