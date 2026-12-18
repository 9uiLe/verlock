# Security

## Reporting a vulnerability

Report a suspected vulnerability privately with a [GitHub Security Advisory](https://github.com/9uiLe/verlock/security/advisories/new). Please do not open a public issue for an unfixed vulnerability, and do not include live secrets, private keys, or customer data in the report.

Include the affected commit or version, the impact, and enough detail to reproduce the problem.

## What the verifier is expected to catch

Signature forgery, a swapped or truncated report, path escape from a bundle, XML external entities, and a policy or toolchain file changed in a pull request without a human looking at it are in scope. See the README for the cases Verlock does not claim to stop, including adversarial tampering by someone who already runs as the developer.

## Dependencies

The Go module depends on `gopkg.in/yaml.v3` v3.0.1 only. Development tools, including `govulncheck`, come from the Nix shell in `flake.nix` and are not linked into the `verlock` binary. CI runs `go vet`, `go test -race`, and `govulncheck ./...` on the Go version in `go.mod`.

`govulncheck` v1.11.0 on Go 1.26.10 reports no vulnerabilities in code this module calls. That release still contains standard-library fixes that landed in later 1.26 patch releases; those symbols are not reachable from Verlock. The toolchain moves when `flake.lock` moves.
