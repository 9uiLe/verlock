# Verlock verification spec (Step 1)

[日本語版](spec.ja.md) · [English README](../README.md)

This document is the contract implemented by `verlock verify`. A later Mac runner must produce bundles this verifier accepts. It does not describe a hosted verification service. The verifier is a local process, normally a lightweight Linux GitHub Actions job.

## 1. Policy file

Path: `.verlock/policy.yaml`. The verifier does not fetch it. The caller passes `--policy`. CI should pass the file from the protected base branch, not the pull request head.

```yaml
version: 1
failOnEmptyMatch: true
sensitivePaths:
  - ".verlock/**"
  - ".github/**"
  - "flake.nix"
  - "flake.lock"
  - "gradlew"
  - "*.gradle*"
  - "*.pbxproj"
  - "*.xcscheme"
  - "*.xctestplan"
  - "Package.swift"
profiles:
  python:
    paths:
      - "**/*.py"
      - "/pyproject.toml"
    checks:
      - id: unit
        adapter: junit-xml/v1
        command: ["pytest", "-q", "--junitxml=reports/junit.xml"]
        timeoutSeconds: 600
        report: reports/junit.xml
        require:
          minExecuted: 1
          maxFailed: 0
          maxErrors: 0
          maxSkipped: 0
```

`examples/policy.yaml` is a full valid file (Python unit + Ruff, plus a web `exit-code/v1` build).

| Field | Rule |
| --- | --- |
| `version` | Integer `1`. |
| `failOnEmptyMatch` | Bool `true` or `false`. Default `true` when omitted. |
| `sensitivePaths` | List of globs. Omitted means the default list in the example. An explicit list replaces the default, so write the defaults out if you want them. |
| `profiles` | One to 64 named profiles, in file order. |
| `profiles.<name>.paths` | One to 64 globs. |
| `profiles.<name>.checks` | One to 32 checks. |
| `id` | `^[a-z][a-z0-9-]{0,62}$`. Unique within the profile. |
| `adapter` | `junit-xml/v1`, `ruff-json/v1`, or `exit-code/v1`. |
| `command` | Non-empty argv, 1 to 32 arguments. No shell string. |
| `timeoutSeconds` | Integer 1..86400. Recorded in the policy digest. The Step 1 verifier does not kill processes. |
| `report` | Required workspace-relative path for JUnit and Ruff. Forbidden for `exit-code/v1`. |
| `require` | Thresholds below. Unknown keys are rejected. |

The check's identity is `profile/id` (for example `python/unit`). Two profiles may both use the id `unit`. The same qualified id must not appear twice. Duplicate YAML keys, anchors, aliases, merge keys, a second document, and unknown fields are rejected. Integers are canonical decimal (`0` or `[1-9][0-9]*`). Bools are only `true` and `false`. Quote a string that YAML would otherwise read as a bool or a number.

### Globs

- Use `/`. Backslash, `..`, and empty segments are rejected.
- A leading `/` anchors the pattern at the repository root. It is not a filesystem absolute path. `/pyproject.toml` matches only that root file.
- A pattern with no `/` matches the base name of a path in any directory. `*.pbxproj` matches `App/project.pbxproj`. `gradlew` matches `gradlew` and `android/gradlew`.
- Any other pattern matches the full relative path from the root. `**` is zero or more segments. `*` and `?` stay inside one segment.
- `.github/**` matches `.github` and everything under the root `.github` directory. It does not match `sub/.github/...`.

### Profile selection

The caller passes the changed paths, including both sides of a rename and the old path of a deletion. A profile matches when any of its globs matches any of those paths. The required checks are the union of the matching profiles, in policy order.

If nothing matches and `failOnEmptyMatch` is true, verification fails with `empty-profile-match`. If it is false, the required set is empty and the bundle must not contain checks.

`--changed-files` accepts:

- one relative path per line (`#` comments and blank lines ignored)
- `git diff --name-status` (`M`, `A`, `D`, `T`, `R100`, `C100`, ...)
- the same records separated by NUL (`git diff --name-status -z`)
- a rename written as `old => new` or `dir/{old => new}/file`

Paths must be relative UTF-8 without `..` or control characters. An illegal path fails closed (`changed-files-invalid`).

### Policy digest

`policy.digest` in the signed predicate is `sha256:` plus the hex SHA-256 of the canonical policy JSON. Canonical JSON uses struct field order, no extra whitespace, and no HTML escaping (`&` stays `&`). Omitted defaults are filled in first, so `failOnEmptyMatch: true` matches an omitted field, and an omitted `sensitivePaths` matches the default list written out explicitly.

Field order:

1. Policy: `version`, `failOnEmptyMatch`, `sensitivePaths`, `profiles`.
2. Profile: `name`, `paths`, `checks`.
3. Check: `id` (unqualified), `adapter`, `command`, `commandString`, `timeoutSeconds`, `report`, `require`.
4. JUnit require: `exitCode`, `minExecuted`, `maxFailed`, `maxErrors`, and `maxSkipped` only when set.
5. Ruff require: `exitCode`, `maxViolations`.
6. Exit-code require: `exitCode`.

`commandString` is the argv joined by spaces. An argument matching `^[A-Za-z0-9_@%+=:,./-]+$` is copied as-is. Any other argument is wrapped in single quotes, with `'` replaced by `'\''`.

Default thresholds when a require field is omitted: `exitCode` 0, JUnit `minExecuted` 0, `maxFailed` 0, `maxErrors` 0, `maxSkipped` unlimited, Ruff `maxViolations` 0. Set `minExecuted: 1` if an empty JUnit file must fail. Set `maxSkipped: 0` if skips must fail.

Operators who want a digest that does not move when Verlock's default sensitive-path list changes should set `sensitivePaths` explicitly.

## 2. Sensitive paths

When changed files are provided, every path is matched against `sensitivePaths`. A hit sets `humanReview.required` in the report and, in Markdown, a "Human review required" section. That does not by itself make `verlock verify` exit 1. The repository's CODEOWNERS or review rules are what force a person to look. Verlock's job is to make the hit obvious.

If changed files are not provided, the report says sensitive-path review was not evaluated. It does not claim the diff is clean.

The default patterns are the list in the example: `.verlock/**`, `.github/**`, `flake.nix`, `flake.lock`, `gradlew`, `*.gradle*`, `*.pbxproj`, `*.xcscheme`, `*.xctestplan`, and `Package.swift`. `flake.nix` and `flake.lock` are included because a pull request that changes the Nix toolchain can change what developers run and what a later verifier job installs.

## 3. Attestation bundle

```text
bundle/
  attestation.json
  artifacts/checks/<profile>/<id>/report    # junit and ruff only
  artifacts/checks/<profile>/<id>/stdout
  artifacts/checks/<profile>/<id>/stderr
```

`attestation.json` is a DSSE envelope. Artifact files must be regular files. The verifier opens them with `O_NOFOLLOW` and then `fstat`, so a symlink cannot replace a report and a file cannot grow past the limit between the check and the read. Each file is at most 20 MiB. The verifier reads only the canonical names in the statement (`checks/<profile>/<id>/report|stdout|stderr`). `verlock sign` refuses a run-record path that leaves the run file's directory, and it refuses symlinks there too.

`verlock sign` is a fixture writer. It copies the run record's termination, exit code, and files into this layout and signs them. It does not execute `command`.

### Run record (`verlock sign --run`)

```json
{
  "commitSHA": "<40 or 64 lowercase hex>",
  "baseSHA": "<40 or 64 lowercase hex>",
  "startedAt": "2026-12-17T00:00:00Z",
  "finishedAt": "2026-12-17T00:01:00Z",
  "checks": [
    {
      "id": "python/unit",
      "termination": "normal",
      "exitCode": 0,
      "startedAt": "2026-12-17T00:00:00Z",
      "finishedAt": "2026-12-17T00:01:00Z",
      "stdout": "stdout.txt",
      "stderr": "stderr.txt",
      "report": "junit.xml"
    }
  ]
}
```

Paths are relative to the run file. `report` is omitted for `exit-code/v1`. With `--changed-files`, the check ids must be exactly the resolved set.

## 4. DSSE and keys

Envelope payload type: `application/vnd.in-toto+json`.

Exactly one signature. `keyid` selects a trust-file entry. An unknown keyid is `unknown-key`. The signature is checked against that key only.

The signed message is the DSSE pre-authentication encoding of the raw payload bytes:

```text
DSSEv1 <len(payloadType)> <payloadType> <len(payload)> <payload>
```

Lengths are ASCII decimal byte counts. Verification hashes or verifies those exact payload bytes. It does not parse JSON and marshal it again. Duplicate JSON keys are rejected after the signature check (`duplicate-json-key`) for the statement, and before it for the envelope.

| Algorithm | Public key | Signature |
| --- | --- | --- |
| `ecdsa-p256` | 65-byte uncompressed point `04 \|\| X \|\| Y`, standard base64 | SHA-256(PAE), then ECDSA. 64-byte raw `R \|\| S`, each 32-byte big-endian. `R` and `S` must be in `[1, n)`. High S is accepted so a Secure Enclave / CryptoKit `rawRepresentation` verifies. |
| `ed25519` | 32 raw bytes, standard base64 | Ed25519 over the PAE bytes themselves, not a prehash. 64 bytes. |

`keyid` is hex(SHA-256(`algorithm` + `"\n"` + raw public key)). The trust file's `keyid` must equal that value.

Step 2 signer: pass the PAE bytes to CryptoKit's message API (`signature(for:)`), which hashes once with SHA-256. Do not hash first and also use the message API. Export `rawRepresentation`, not ASN.1 DER. Ed25519 is for software keys and tests. The Secure Enclave path is P-256.

`trusted-keys.json`:

```json
{
  "version": 1,
  "keys": [
    {
      "keyid": "<64 lowercase hex>",
      "algorithm": "ecdsa-p256",
      "publicKey": "<standard base64>",
      "notBefore": "2026-01-01T00:00:00Z",
      "notAfter": "2027-01-01T00:00:00Z",
      "comment": "optional, not authenticated"
    }
  ]
}
```

`notBefore` / `notAfter` are optional RFC3339 instants. Outside the window the result is `key-validity`. One to 128 keys. Duplicate keyids, unknown algorithms, and unknown JSON fields are rejected.

`verlock keygen` writes `private.key` (mode 0600) and `public.json`. The private file is labeled `verlock-test-private-key-v1` and is an exportable test secret.

## 5. Statement and predicate

Statement `_type`: `https://in-toto.io/Statement/v1`.

`predicateType`: `https://github.com/9uiLe/verlock/predicate/verify/v1`.

`subject[0]` is the attested commit:

```json
{ "name": "gitCommit", "digest": { "sha1": "<40 lowercase hex>" } }
{ "name": "gitCommit", "digest": { "sha256": "<64 lowercase hex>" } }
```

A 40-character commit uses `sha1`. A 64-character commit uses `sha256`. The hex matches `target.commitSHA`. The remaining `subject[]` entries list every artifact `{ "name", "digest": { "sha256": "<64 lowercase hex>" } }` once. A bundle that omits the `gitCommit` subject is still accepted, so Step 1 fixtures keep verifying.

Predicate version is `1`. It contains:

| Field | Contents |
| --- | --- |
| `target.commitSHA`, `target.baseSHA` | 40 or 64 lowercase hex. GitHub's SHA-1 object ids are 40 characters. SHA-256 Git object ids are 64. |
| `policy.digest` | The digest from section 1. |
| `timestamps.startedAt`, `finishedAt`, `expiresAt` | RFC3339. `startedAt <= finishedAt < expiresAt <= finishedAt + 30 minutes`. |
| `checks[].id` | Qualified `profile/id`. |
| `checks[].adapter` | The policy adapter. |
| `checks[].command` | The policy argv. |
| `checks[].commandString` | The resolved command string from section 1. |
| `checks[].reportPath` | The policy `report` path, or `""` for exit-code. |
| `checks[].termination` | `normal`, `timeout`, `signal`, or `start-failure`. |
| `checks[].exitCode` | `normal`: 0..255. `signal`: 1..127. `timeout` and `start-failure`: `-1`. |
| `checks[].startedAt`, `finishedAt` | Inside the bundle window. |
| `checks[].artifacts[]` | `name`, `role` (`report`, `stdout`, `stderr`), `size` (bytes), `sha256` (64 lowercase hex). |

The predicate does not carry a pass/fail bit or reported counts. The verifier recomputes those from the artifact bytes and the policy it was given.

`verlock sign` sets `expiresAt` to `finishedAt` plus 30 minutes. A verifier whose clock is more than 5 minutes behind `startedAt` or `finishedAt` rejects the bundle as metadata. A clock at or after `expiresAt` yields `expired`.

## 6. Adapters

Every adapter requires `termination: normal` and `exitCode` equal to `require.exitCode` (default 0). `timeout`, `signal`, and `start-failure` fail with `termination` even if a report looks successful. The signed termination is an observation from the signer. Step 1 software keys do not prove that observation. Report bytes are still evaluated independently.

### `junit-xml/v1`

- Reject a `DOCTYPE`, an entity declaration, or an XML directive (`junit-xxe`). External entities are not resolved.
- Reject documents over 20 MiB, deeper than 32 levels, or not well formed (`junit-parse`).
- Count leaf `<testcase>` elements (a testcase that does not contain another testcase). Do not use `tests`, `failures`, `errors`, or `skipped` attributes as the counts.
- If those attributes are present on a `<testsuite>` or `<testsuites>`, they must equal the leaf counts in that element's subtree (`junit-attribute-mismatch`). `tests` includes skipped cases.
- Identity is `classname` + name. Duplicates fail (`junit-duplicate-id`). A missing name fails the parse.
- A case with both `skipped` and `failure` or `error` is rejected.
- Executed = leaf cases minus skipped cases.
- `executed < minExecuted` → `junit-min-executed`.
- `failed > maxFailed` → `junit-max-failed`.
- `errors > maxErrors` → `junit-max-errors`.
- `skipped > maxSkipped` when `maxSkipped` is set → `junit-max-skipped`.

An exit code of 0 with zero executed tests fails when `minExecuted` is at least 1. An exit code of 0 with every test skipped fails `junit-min-executed` and, when configured, `junit-max-skipped`.

### `ruff-json/v1`

The file must be one JSON array of objects. Duplicate keys fail `duplicate-json-key`. A non-array, a non-object element, or trailing data is `ruff-parse`.

An empty or whitespace-only file is `ruff-empty`. `[]` is zero violations and is allowed when `maxViolations` is 0. Each object is one violation, including unknown fields Ruff may add. `violations > maxViolations` is `ruff-max-violations`.

### `exit-code/v1`

No report file. The check records normal termination and the configured exit code only. It does not claim that tests ran.

## 7. Verification procedure

1. Parse and digest `--policy`. Invalid policy → `policy-invalid`.
2. Parse `--trust`.
3. If `--changed-files` is set, parse it, resolve profiles, and record sensitive-path hits.
4. Read `attestation.json` and verify the DSSE signature over the raw payload. On failure, stop. Do not treat the body as evidence.
5. Reject a wrong payload type, statement type, or predicate type.
6. Compare policy digest, commit, base, expiry, commands, adapters, report paths, and the required check set.
7. For each required check, compare artifact names, roles, sizes, and SHA-256 to the files and to `subject`. On mismatch, do not evaluate the report (a swapped file must not be able to pass).
8. Run the adapter on the bytes that matched.

Exit codes: 0 pass, 1 fail (report on stdout, `verlock: fail` on stderr), 2 bad flags. Markdown stdout is safe to append to `$GITHUB_STEP_SUMMARY`.

The report notice is one of:

- `Signature and bundle content were verified offline. Current PR mergeability and freshness were not queried.`
- `The signature is valid, but bundle content failed verification. Current PR mergeability and freshness were not queried.`
- `The signature or bundle was not accepted. Current PR mergeability and freshness were not queried.`

### Reason codes

| Code | When |
| --- | --- |
| `policy-invalid` | Policy YAML is missing, empty, or rejected. |
| `trust-invalid` | Trust file is rejected. |
| `changed-files-invalid` | The changed-path list is illegal. |
| `bundle-unreadable` | `attestation.json` cannot be read. |
| `envelope-invalid` | The DSSE JSON is the wrong shape. |
| `duplicate-json-key` | An object repeats a key. |
| `payload-type` | `payloadType` is not `application/vnd.in-toto+json`. |
| `statement-invalid` | The payload is not a strict statement. |
| `statement-type` | `_type` is not the in-toto Statement v1 URI. |
| `predicate-type` | `predicateType` is not the Verlock URI. |
| `signature-invalid` | The signature does not match the selected key and raw payload. |
| `unknown-key` | `keyid` is not in the trust file. |
| `key-validity` | The key is outside `notBefore` / `notAfter`. |
| `metadata-invalid` | Timestamps, termination, or digests are not in the allowed shape. |
| `expired` | `now >= expiresAt`. |
| `policy-digest` | The signed digest is not the digest of `--policy`. |
| `commit-sha` | `commitSHA` does not match `--expected-sha`. |
| `base-sha` | `baseSHA` does not match `--expected-base`. |
| `command-mismatch` | Argv or `commandString` differs from the policy. |
| `adapter-mismatch` | `adapter` differs from the policy. |
| `report-path` | `reportPath` differs from the policy. |
| `missing-check` | A required check is absent. |
| `extra-check` | A check is not in the required set. |
| `duplicate-check` | The same check id appears twice in the statement. |
| `empty-profile-match` | No profile matched and `failOnEmptyMatch` is true. |
| `artifact-missing` | A named artifact is missing or not a regular file. |
| `artifact-size` | The file length differs from `size`, or exceeds 20 MiB. |
| `artifact-digest` | SHA-256 differs from the predicate or the subject. |
| `artifact-set` | Names, roles, or the subject set are not exactly the adapter's set. |
| `termination` | Termination is not `normal`. |
| `exit-code` | The exit code is not the policy's `exitCode`. |
| `junit-parse` | JUnit XML is empty, hostile in structure, or not well formed. |
| `junit-xxe` | A DOCTYPE or entity declaration is present. |
| `junit-attribute-mismatch` | A suite summary attribute disagrees with leaf testcases. |
| `junit-duplicate-id` | Two leaf testcases share an identifier. |
| `junit-min-executed` | Executed cases are below `minExecuted`. |
| `junit-max-failed` | Failures exceed `maxFailed`. |
| `junit-max-errors` | Errors exceed `maxErrors`. |
| `junit-max-skipped` | Skips exceed `maxSkipped`. |
| `ruff-parse` | Ruff JSON is not one array of objects. |
| `ruff-empty` | The Ruff file is empty. `[]` is not empty. |
| `ruff-max-violations` | Objects in the array exceed `maxViolations`. |

Untrusted strings (testcase names, failure messages, Ruff messages) are escaped in Markdown and stripped of newlines in text. They are JSON-escaped in `--format json`.

## 8. GitHub Actions

`verlock gha-verify` is the Actions entry point. It does not check out the pull request and it does not run git hooks. The reusable workflow is `.github/workflows/verify-reusable.yml`. The caller example is `examples/workflows/verlock-verify.yml`. Operator steps, the trust model, and the optional Check Run are in [docs/github-actions.md](github-actions.md).

The command:

1. Reads the pull request, or a commit, from the GitHub API.
2. Reads `.verlock/policy.yaml` and `.verlock/trusted-keys.json` from the repository default branch, not from the pull request head.
3. Reads changed paths from `GET /repos/{owner}/{repo}/pulls/{n}/files`, including a rename's previous name. A commit target uses the compare API.
4. Downloads the tarball of `refs/verlock/pr-<N>` or `refs/verlock/sha-<SHA>` (or `--bundle-ref`) and extracts it in a fresh directory.
5. Runs the offline procedure in section 7 with `--expected-sha` set to the head SHA and `--expected-base` set to the base SHA. The changed-file list is always supplied, so a successful evaluation is `verified-pass` or `verified-needs-human-review`.
6. Writes a Markdown summary. The workflow appends it to `$GITHUB_STEP_SUMMARY`.

Exit 1 is `failed-verification`, including a bundle, policy, or trust file that could not be fetched. `verified-needs-human-review` exits 0 and names the sensitive paths and the attempt history. The repository's review rules decide whether that blocks merge.

Spot checks and full CI for release or high-risk changes stay the operator's policy. They are not part of this verifier.

## 9. Verdicts

`verlock verify` classifies the report as exactly one of:

| Verdict | When | Exit |
| --- | --- | --- |
| `verified-pass` | Signature and content passed, changed files were evaluated, and no sensitive path matched. | 0 |
| `verified-needs-human-review` | The same, and at least one changed path matched `sensitivePaths`. | 0 |
| `offline-verified` | Signature and included checks passed, and changed files were not supplied. | 0 |
| `failed-verification` | The signature or the bundle content was rejected. | 1 |

Text, Markdown, JSON, and the process exit code each handle every verdict. A new verdict is a compile error in those handlers. Human review never hides a failed verification.

## 10. Attempt history

A bundle produced by `verlock run` may include `predicate.attempts`:

| Field | Rule |
| --- | --- |
| `scope` | `pr` or `sha`. |
| `repo` | `owner/name`. |
| `pullRequest` | Required for `pr`, absent for `sha`. |
| `commitSHA` | The run's head (40 or 64 lowercase hex), or empty when the commit was not known. |
| `count` | Total attempts, including ones dropped from `history`. |
| `failures` | Attempts that failed, errored, or were still `running` when a later attempt started. |
| `history` | At most 64 recent entries. Each finished entry has RFC3339 timestamps and outcome `passed`, `failed`, `error`, or `running`. |

Missing `attempts` is valid (Step 1 fixtures). A present object that fails the rules is `metadata-invalid`. The counts are signed observations. The verifier prints them and does not treat them as the pass/fail bit.

`policy.blobSHA`, when present, is the Git blob id of the default-branch policy (40 or 64 lowercase hex). The offline verifier does not re-fetch it.

## 11. Local runner

`verlock run --repo owner/name` takes `--pr N` or `--sha` (40 or 64 lowercase hex), not both. It calls the GitHub API, never a local checkout:

1. Default branch, pull request head and base, or a three-dot compare against the default branch.
2. Changed paths, including a rename's old path. A compare that returns 300 files fails closed.
3. `.verlock/policy.yaml` on the default branch, with the blob SHA.
4. `GET /repos/{owner}/{repo}/tarball/{sha}`.

Extraction rejects absolute paths, `..`, hard links, special files, symlinks whose target leaves the tree, archives over 256 MiB compressed, 1 GiB uncompressed, or 100000 entries, and files over 64 MiB. GitHub's single top-level directory is removed. Setuid bits are not kept.

Resolved policy commands run with `exec.Command` argv. There is no shell. The environment is an allowlist: `PATH`, workspace `HOME`, `CFFIXED_USER_HOME`, `GRADLE_USER_HOME`, `TMPDIR`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_SYSTEM=/dev/null`, optional `DEVELOPER_DIR`, and optional `USER`. A timeout becomes `timeout` / exit `-1`. Failure to start, or captured output over 20 MiB, becomes `start-failure`. On macOS, `--seatbelt auto` or `on` prefixes the argv with `sandbox-exec -f <test profile>`.

The attempt ledger lives at `~/.verlock/ledger/pr/<owner>/<name>/<n>.json` or `.../sha/<owner>/<name>/<sha>.json`. The bundle is written to `--out` or `~/.verlock/bundles/...`. `--publish-ref` must match `refs/verlock/...` and is force-updated from a fresh repository, not from the checkout under test.

## 12. Daemon socket

`verlock daemon` binds a Unix socket, mode `0600`. A symlink at that path is refused. One request is one JSON object, at most 4096 bytes, with no unknown fields:

```json
{"repo":"owner/name","pr":12}
{"repo":"owner/name","sha":"<40 or 64 lowercase hex>"}
```

Exactly one of `pr` and `sha` is set. The response is `{"ok":true,"bundlePath":"...","commitSHA":"...","baseSHA":"...","keyID":"...","outcome":"passed"}` or `{"ok":false,"error":"..."}`.

## 13. Seatbelt profiles

`verlock seatbelt-profile` prints SBPL. Paths are absolute, control characters are rejected, and `"` and `\` are escaped inside quotes. The AI profile starts from `(allow default)` and then denies `file-read*`, `file-write*`, `file-write-create`, and `file-write-unlink` on the verlock home and, when the path is under `/Users`, on `/System/Volumes/Data` plus that path. It denies writes under `~/Library/LaunchAgents` and denies `lsopen`, `appleevent-send`, and `job-creation`. The test profile denies the `keys` directory and the control socket, including `network-outbound` and `network-bind` to the socket path.

`verlock ai-exec -- command...` applies the AI profile with `sandbox-exec` on macOS and exits 2 elsewhere.
