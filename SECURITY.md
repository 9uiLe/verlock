# Security

[日本語版](SECURITY.ja.md)

## Reporting a vulnerability

Report a suspected vulnerability privately with a [GitHub Security Advisory](https://github.com/9uiLe/verlock/security/advisories/new). Please do not open a public issue for an unfixed vulnerability, and do not include live secrets, private keys, or customer data in the report.

Include the affected commit or version, the impact, and enough detail to reproduce the problem.

## What the verifier is expected to catch

Signature forgery, a swapped or truncated report, path escape from a bundle, XML external entities, and a policy or toolchain file changed in a pull request without a human looking at it are in scope. See the README for the cases Verlock does not claim to stop, including adversarial tampering by someone who already runs as the developer.

## Dependencies

The Go module depends on `gopkg.in/yaml.v3` v3.0.1 only. The runner, daemon, Seatbelt generator, and software signer are in that module. The Swift Secure Enclave helper is a separate program and is not linked into the Linux binary. Development tools, including `govulncheck`, come from the Nix shell in `flake.nix` and are not linked into the `verlock` binary. CI runs `go vet`, `go test -race`, and `govulncheck ./...` on the Go version in `go.mod`.

The daemon's GitHub token stays in the daemon process. Socket requests cannot set it, and check processes do not receive it. A publish URL with embedded userinfo is rejected.

The GitHub Actions verifier checks out the pinned `9uiLe/verlock` commit and reads policy, trust, changed paths, and the `refs/verlock` bundle from the API. It does not check out pull-request code. The job token is read-only. A Check Run or pull request comment is an operator's GitHub App, not a credential in this binary. See [docs/github-actions.md](docs/github-actions.md).

`go.mod` selects Go 1.26.12 so `govulncheck` v1.11.0 does not report the `net/http` findings that are reachable from the GitHub client on Go 1.26.10. The Nix pin stays on nixos-26.05 for the four-system shell; CI installs the `go.mod` version.
