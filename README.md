# Verlock

[日本語版](README.ja.md)

Verlock lets a developer run tests on their own Mac, then gives a pull request a signed attestation that a lightweight Linux GitHub Actions job can check on its own. The job does not re-run the suite. It checks the signature, the policy, the commit, and the report bytes, and it prints a pass or fail a reviewer can read.

There is no always-on verification server. GitHub Actions is the verifier.

## Components

| Component | Role |
| --- | --- |
| `verlock verify` | The offline check. It does not query GitHub. |
| `verlock run`, `verlock daemon` | Local runner. `run` fetches the pull request from the GitHub API, runs the default-branch policy, and signs the bundle. `daemon` accepts the same target on a Unix socket. |
| `macos/verlock-se-signer` | Mac signer. Uses a non-exportable Secure Enclave P-256 key. |
| `verlock gha-verify` | What the reusable GitHub Actions workflow runs: default-branch policy and trust, the pull request's changed files from the API, and the bundle on `refs/verlock/pr-N`. |

On a Mac, test processes can be wrapped in Seatbelt. Linux CI runs the verifier, the runner against a mock GitHub, and the Seatbelt generator. It does not compile the Swift helper.

Guides: [verification spec](docs/spec.md), [macOS setup](docs/macos-setup.md), [GitHub Actions](docs/github-actions.md), [security reports](SECURITY.md).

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
- If they can use the signing key, lie about process termination. `verlock keygen` / `verlock sign` keys are exportable software keys for tests. They are not a production boundary.

Random spot-check CI, and full CI for high-risk or release changes, are outside Verlock. Each repository operator decides when those run. Verlock does not replace them. This repository's own sampler is [`.github/workflows/spot-check.yml`](.github/workflows/spot-check.yml), described in [docs/github-actions.md](docs/github-actions.md). The sampler is used only for verlock's own development; adopter repositories do not run that workflow.

Other limits, by design:

- The verifier trusts the policy file and trust file it is given. `verlock gha-verify` reads both from the default branch. A pull request that edits `.verlock/` or CI config is reported as needing human review; it is not, by itself, a failed signature check.
- Exit status is a signed observation. Report contents (JUnit, Ruff JSON) are evaluated again on the verifier. `exit-code/v1` does not prove that any test ran.
- The check is about one head commit and one base commit. It does not attest a merge commit, and it expires 30 minutes after the run finishes.

## Architecture

```mermaid
flowchart LR
  mac["Developer Mac: verlock run"] --> ref["refs/verlock/pr-N"]
  pin["Pinned verlock commit"] --> job["GitHub Actions: verlock gha-verify"]
  api["GitHub API: default-branch policy and trust, pull request files"] --> job
  ref --> job
  job --> summary["Step summary: verified-pass, verified-needs-human-review, or failed-verification"]
```

On the Mac, `macos/verlock-se-signer` signs with a non-exportable P-256 key in the Secure Enclave, and lightweight Seatbelt rules wrap AI agents and test processes. The helper signs the DSSE pre-authentication encoding once with SHA-256 and emits 64-byte raw R||S. Setup is in [docs/macos-setup.md](docs/macos-setup.md). The Actions half is in [docs/github-actions.md](docs/github-actions.md). The job checks out the pinned Verlock commit, not the pull request.

## Decision contracts

Verification and execution outcomes are closed sums, not booleans. `verlock verify` returns one of `verified-pass`, `verified-needs-human-review`, `offline-verified`, or `failed-verification`. `verlock gha-verify` returns that verdict, or an unavailable fetch, and an unavailable fetch is `failed-verification`. Process endings are `exited`, `timed out`, `signaled`, or `start failed`. Renderers and the exit code implement a handler method for every case, so a new outcome fails the build until each consumer names it.

Facts that have already been checked are proof values minted only by the package that checked them: a parsed policy, a signature checked against the trust file, a fetched GitHub tree, and a finished local run. Later steps take those values, so an unverified blob cannot be passed in by accident. Policy matching, report evaluation, verdict selection, and Seatbelt text are pure. GitHub, tar extraction, processes, the Unix socket, the Swift helper, and bundle writes stay at the edge.

A pass that needs human review still exits 0. Sensitive-path hits are reported; they are not a failed signature. `offline-verified` means the bundle's checks passed and no changed-file list was supplied, so profile selection was not evaluated.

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

| Exit | Meaning |
| --- | --- |
| 0 | Pass, including `verified-needs-human-review`, which names the sensitive paths and the attempt history. |
| 1 | `failed-verification`. The report names reason codes. |
| 2 | The flags were wrong. |

- `--format markdown` is for a GitHub Actions job summary. Test names and failure messages are escaped.
- `--format json` is the same result for machines.
- `--now` overrides the clock for tests. Do not set it in CI.
- `--changed-files` is a file list, `git diff --name-status`, or the NUL-separated `-z` form. Renames contribute both paths. Deletions contribute the old path. Without this flag the command still checks the signature and each included check, and it says that profile selection was not evaluated.

Take `--policy` and `--trust` from the default branch, not from the pull request head. `verlock gha-verify` does that itself.

The full schema, digest, adapters, and reason codes are in [docs/spec.md](docs/spec.md). [`examples/policy.yaml`](examples/policy.yaml) is a valid policy.

## Run checks locally

`verlock run` asks the GitHub API for:

- the pull request, or a commit compared with the default branch
- `.verlock/policy.yaml` on the default branch, and its blob SHA
- the target commit tarball

It does not read a local `.git` directory. The tarball is extracted with symlink and path-traversal checks. Only the policy's argv is executed, with `exec` and an explicit environment: `HOME` points at the run workspace, `CFFIXED_USER_HOME` at the real home, `GRADLE_USER_HOME` and `TMPDIR` at the workspace, and Git config is `/dev/null`. `GITHUB_TOKEN` is not passed to the check.

Each attempt is recorded under `~/.verlock` and copied into the signed predicate (`attempts.count`, `attempts.failures`, and recent history). The verifier prints that history and still judges the report bytes itself. A crashed attempt is recorded as an error on the next run.

```bash
export VERLOCK_GITHUB_TOKEN=...   # or GITHUB_TOKEN; not a flag
verlock run \
  --repo owner/name --pr 12 \
  --key .verlock/test-keys/private.key \
  --out verlock-bundle
```

| Flag or mode | Behavior |
| --- | --- |
| `--key` | Software test signer. |
| `--signer-bin X --signer-label L` | External signer, used on a Mac in place of `--key`. The runner calls `X pubkey --label L` and `X sign --label L` (see `internal/cli/run.go`). Example: `--signer-bin /usr/local/libexec/verlock/verlock-se-signer --signer-label release`. |
| `--seatbelt auto` | Wraps checks with `sandbox-exec` on macOS. No-op on Linux. |
| `--seatbelt on` | Same wrap. Fails on Linux. |
| `--publish-ref refs/verlock/pr-12` | Replaces that git ref with the bundle. The remote URL must not contain a token. A token is given to Git through an askpass helper. |

`verlock daemon` listens on a Unix socket (default `~/.verlock/verlock.sock`, mode 0600) and accepts only `{"repo","pr"}` or `{"repo","sha"}`. Unknown fields and bodies over 4096 bytes are rejected. The client cannot choose the command, the policy path, or a pass bit.

## Seatbelt

`verlock seatbelt-profile --kind ai` prints a profile that allows the default action (so Xcode, simulators, Gradle, and the network keep working) and denies read, write, create, and unlink on `~/.verlock`, including the `/System/Volumes/Data/Users/...` spelling and unlinking the directory itself. It also denies writes to `~/Library/LaunchAgents`, `lsopen`, `appleevent-send`, and `job-creation`.

`verlock seatbelt-profile --kind test` denies `~/.verlock/keys` and the control socket. The runner writes that profile and, on macOS, execs `sandbox-exec -f profile -- <policy argv>`.

```bash
verlock ai-exec -- cursor-agent
```

`ai-exec` requires macOS. On Linux it exits 2 without running the command.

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

Do not register a `keygen` private key as a repository trust key for real pull requests. Register the public key printed by `verlock-se-signer keygen` instead. See [docs/macos-setup.md](docs/macos-setup.md).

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

`go.mod` asks for Go 1.26.12. GitHub Actions installs that version and runs `govulncheck` v1.11.0. 1.26.10, the Go that the current nixos-26.05 pin still ships, has reachable `net/http` findings once the runner calls `http.Client`, and 1.26.12 fixes them. `nix develop` therefore may provide an older patch than CI until that pin moves; CI follows `go.mod`. The only module dependency is `gopkg.in/yaml.v3` v3.0.1 (MIT and Apache-2.0), which is the current release; see `NOTICE` and `THIRD_PARTY/yaml.v3/LICENSE`. DSSE and both signature algorithms use the Go standard library so P-256 signatures stay in raw R||S form.

Vulnerability reports go to the process in [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
