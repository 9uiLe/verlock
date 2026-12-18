# GitHub Actions

[日本語版](github-actions.ja.md) · [English README](../README.md)

Verlock's verifier is a reusable workflow plus `verlock gha-verify`. The job reads a signed bundle and the protected copies of policy and trust. It does not re-run the test suite, and it does not execute pull-request code.

There is no Verlock server. GitHub Actions is the verifier.

## Adopt Verlock

1. Add `.verlock/policy.yaml` on the default branch. [`examples/policy.yaml`](../examples/policy.yaml) is a valid file. This repository's own policy is [`.verlock/policy.yaml`](../.verlock/policy.yaml): `go vet ./...` and `go test -race ./...` when Go files, `go.mod`, or `go.sum` change. `failOnEmptyMatch` is false so a docs-only pull request has an empty check set. Sensitive paths still ask for a person.
2. Add `.verlock/trusted-keys.json` on the default branch. Register the public key printed by `verlock-se-signer keygen`. Do not register a `verlock keygen` software key for real pull requests. The file format is in [spec.md](spec.md).
3. On the developer machine, run the checks and publish the bundle to the orphan ref:

```bash
export VERLOCK_GITHUB_TOKEN=...   # contents: write on the repository; not a flag
verlock run \
  --repo owner/name --pr 12 \
  --signer-bin /usr/local/libexec/verlock/verlock-se-signer \
  --signer-label release \
  --publish-remote https://github.com/owner/name.git \
  --publish-ref refs/verlock/pr-12
```

The remote URL must not contain a token. For a commit with no pull request, publish `refs/verlock/sha-<SHA>` and pass `--sha`. The ref is replaced. It is not a branch reviewers merge.

4. Copy [`examples/workflows/verlock-verify.yml`](../examples/workflows/verlock-verify.yml) into the adopting repository as `.github/workflows/verlock-verify.yml`. Replace the `uses` SHA with the 40-character commit of `9uiLe/verlock` you have reviewed. That commit must contain `.github/workflows/verify-reusable.yml`. The example pins `669c309e9c562d0b4e51a59da2b9ea388e4bc60c`, the commit that added the workflow. A squash merge does not keep that SHA, so replace it with the 40-character merge commit you have reviewed before relying on it.

The called workflow checks out that same commit (`job.workflow_sha` of `9uiLe/verlock`), builds `verlock`, and runs `verlock gha-verify`. One pin covers the workflow text and the binary. A second input cannot point the binary at a different commit.

`verlock gha-verify` then:

- reads the pull request (or `--sha`) from the GitHub API
- reads `.verlock/policy.yaml` and `.verlock/trusted-keys.json` from the repository **default branch**
- reads the changed-file list from `GET /repos/{owner}/{repo}/pulls/{n}/files` (a commit target uses the compare API, which fails closed at 300 files)
- resolves `refs/verlock/pr-<N>` or `refs/verlock/sha-<SHA>` through the Git refs API, downloads that commit's tarball, and extracts it without running git hooks
- runs the offline verifier and writes Markdown to stdout

The workflow appends that Markdown to `$GITHUB_STEP_SUMMARY`.

Optional inputs, set on the caller:

| Input | Meaning |
| --- | --- |
| `bundle_ref` | A `refs/verlock/...` ref. Empty selects the pull-request or commit ref above. |
| `sha` | A 40- or 64-character lowercase hex commit. Used only when the event is not `pull_request`. |

On `pull_request`, the reusable workflow takes the pull request number from the event. It ignores `sha`, so the caller's input cannot retarget the check to an older commit while the event is still a pull request.

A fork contributor cannot push `refs/verlock/pr-N` to the upstream repository. Someone who can write to the base repository publishes the bundle. The workflow only reads it.

## Verdicts

| Verdict | Job | What the summary shows |
| --- | --- | --- |
| `verified-pass` | exit 0 | Signature, policy, commit, and reports passed. No sensitive path matched. |
| `verified-needs-human-review` | exit 0 | The same, plus the sensitive paths that matched and the signed attempt history. |
| `offline-verified` | exit 0 | Checks passed and no changed-file list was evaluated. `gha-verify` always requests the list, so this verdict means the list was not supplied. |
| `failed-verification` | exit 1 | The signature or the bundle content was rejected, or the policy, trust file, file list, or bundle ref could not be fetched. |

`verified-needs-human-review` is a pass. CODEOWNERS or a ruleset on the sensitive paths is what makes a person look. The summary names the paths and the attempt history (`count`, `failures`, and each recorded outcome). The history is a signed observation. It is not the pass/fail bit.

`failed-verification` exits 1. A sensitive-path hit does not hide a failed signature, and a failed signature is not reported as a review pass.

Fetch failures use these `gha-verify` codes. They are not `verlock verify` reason codes:

| Code | When |
| --- | --- |
| `source-unavailable` | The pull request, compare, changed-file list, or default-branch policy could not be read. |
| `trust-unavailable` | `.verlock/trusted-keys.json` could not be read from the default branch. |
| `bundle-unavailable` | The `refs/verlock/...` ref or its tarball could not be read. |
| `bundle-invalid` | The tarball has no regular `attestation.json`. |

## Security model

The verifier job's `GITHUB_TOKEN` is `contents: read` and `pull-requests: read`. Checkout uses `persist-credentials: false`. Every action is pinned to a 40-character SHA. GitHub context enters `run:` only through `env:`.

What the job checks out is `9uiLe/verlock` at `job.workflow_sha`. That is the commit named on the caller's `uses:` line. The pull request head, the merge commit, and `github.sha` are not checkout refs. `actions/checkout` of the caller repository is not a step.

The Go toolchain is the official 1.26.12 archive from go.dev, checked against a pinned SHA-256 before it is extracted. The verifier restores no dependency cache and no build cache, so pull request content cannot influence the verifier binary through a cache.

Policy and trust are contents-API reads with `ref` set to the default branch name returned by the repository API. A pull request that edits `.verlock/policy.yaml` or `.verlock/trusted-keys.json` does not change the bytes the job verifies. Those paths are sensitive, so the summary says a person should look, and the signed policy digest still has to match the default-branch file. If the default branch moved after the developer ran, verification fails with `policy-digest` until they run again.

Changed paths come from the pulls files API, including a rename's old name. A list inside the pull request cannot replace that response.

The bundle ref is downloaded as a tarball of one commit object. `git` is not invoked, so a hook in the bundle commit or in the runner image's checkout is not executed. The extract rejects paths that leave the destination. The verifier then opens `attestation.json` and the named artifacts only.

`pull_request` is the event to use. The token cannot write, and for a fork the workflow file that runs is the one GitHub selected for that event. A pull request can still edit the **caller** workflow in the adopting repository, which is why `.github/**` belongs in `sensitivePaths` and should have a required reviewer. The reusable workflow body stays at the pinned SHA.

`pull_request_target` and `workflow_run` are the privileged events. They run with the default branch's workflow and a token that can be granted write access. Checking out `github.event.pull_request.head.sha` or `github.event.workflow_run.head_sha` in those events executes untrusted code with that token. Verlock's workflows do not use those events. Do not add a checkout of the head SHA to a wrapper that does.

`job.workflow_sha` is the called workflow's commit on github.com. It is not available on GitHub Enterprise Server. This workflow fails closed when that value is empty or not 40 lowercase hex characters.

## Check runs and pull request comments

The step summary is the built-in result. It needs no extra permission.

Posting a Check Run or a pull request comment needs a write token. That token does not belong in the verify job, and it does not belong in the `verlock` binary. Verlock stays a command a job runs. It does not hold a GitHub App key, and there is no Verlock service waiting to post.

An operator who wants a comment can add a GitHub App whose only repository permissions are:

- Checks: read and write, if the App creates a check run
- Pull requests: read and write, if the App comments
- Contents: read, if the App reads the repository at all

Install the App on the adopting repository. Store the App id and private key in the operator's own secret store. A separate job, or a program the operator runs, exchanges those for an installation token and creates the check. Give that job nothing else. In particular, do not check out the pull request and do not pass the installation token to a script from the pull request.

A serverless shape of the same idea is a `workflow_run` workflow that lives on the default branch, triggers when "Verlock verify" completes, and uses the default `GITHUB_TOKEN` with `checks: write` and `pull-requests: write`. It reads `github.event.workflow_run.conclusion`. It must not check out `github.event.workflow_run.head.sha`. Verlock does not ship that workflow: the moment it has write permissions it is no longer the read-only verifier, and a mistake in a later edit would be inside the tool people copy. Keep the publisher next to the App credential, in the operator's repository, and keep the verifier read-only.

The verify job already exits 1 on `failed-verification`, so branch protection can require the job without a comment. `verified-needs-human-review` stays green; require a review on the sensitive paths separately.

## Spot checks are the operator's policy

Random spot-check CI and full CI for releases are not part of verification. A signed bundle says the developer machine ran the policy commands. It does not watch the machine afterwards, and it does not re-run the suite on GitHub. Each repository decides when GitHub should run the suite anyway.

`9uiLe/verlock` decides that in [`.github/workflows/spot-check.yml`](../.github/workflows/spot-check.yml). That file is this repository's development workflow. Adopter repositories do not run it, and the reusable verifier does not call it. The workflow refuses to run unless `github.repository` is `9uiLe/verlock`.

The sampler is `verlock ci-plan`. It runs the full suite when any of these are true:

- `workflow_dispatch` with the force input (the default)
- a tag push
- a push to the default branch
- a changed path matches the sensitive patterns in the base-branch policy, unioned with this repository's built-in list (`.verlock/**`, `.github/**`, `flake.nix`, `flake.lock`, `go.mod`, `go.sum`, `macos/**`)
- the last eight hex digits of the head commit, mod 100, are below the sample percentage (20 in the workflow)

Other pull requests skip the full suite and the final `result` job still succeeds, so the check can be required without forcing every pull request through the race detector. The full suite is `go vet ./...`, `go test -race ./...`, `govulncheck ./...`, `verlock workflow-check`, and `nix flake check`.

`govulncheck` stays in that workflow rather than in `.verlock/policy.yaml`. The local attestation runs `go vet` and `go test -race`. The vulnerability database changes without a code change, and the spot check is where this repository re-runs it.

An adopting repository can copy the shape: a gate job, a percentage or a path rule, an always-on run for tags and the default branch, and a `result` job so a deliberate skip is green. The percentage and the path list are that repository's choice. Verlock does not impose them.

## Pins, permissions, and the Nix pin

Workflow files under `.github/workflows` and `examples/workflows` are checked by `verlock workflow-check`. `uses` must be an allowlisted action at a 40-character SHA. `run` blocks must not contain `${{`. `permissions` are `contents: read` and, on the verify job, `pull-requests: read`. `pull_request_target` and `workflow_run` are rejected. `actions/checkout` must set `persist-credentials: false`, and a checkout `ref` expression must be `${{ job.workflow_sha }}`.

`go.mod` asks for Go 1.26.12. The actions workflows download the official Go 1.26.12 archive from go.dev, verify its SHA-256, and extract it under `RUNNER_TEMP`, because the runner image does not cache 1.26.12 and setup-go spent several seconds downloading and caching it. `flake.nix` tracks nixpkgs `nixos-26.05` so the shell still builds on `x86_64-darwin`. That pin's Go is 1.26.10. `govulncheck` reports reachable `net/http` findings for 1.26.10 once the GitHub client is in the program, and 1.26.12 fixes them. `nix develop` can therefore be one patch behind CI until nixpkgs moves. CI follows `go.mod`. The only module dependency remains `gopkg.in/yaml.v3` v3.0.1.
