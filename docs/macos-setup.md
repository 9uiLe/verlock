# macOS Secure Enclave signer

[日本語版](macos-setup.ja.md) · [English README](../README.md)

`verlock-se-signer` creates a non-exportable P-256 key in the Secure Enclave and signs the DSSE pre-authentication bytes that `verlock verify` checks. The key is created with `privateKeyUsage` and without a Touch ID requirement, so later signatures do not prompt. The first `keygen` can still show a keychain prompt.

Linux CI does not build this package. The sources keep the Secure Enclave calls behind `os(macOS)` so the control flow is explicit.

## Build

From `macos/verlock-se-signer`, with Xcode or the Swift 5.9 toolchain on macOS 13 or newer:

```bash
swift build -c release
```

The binary is `.build/release/verlock-se-signer`.

## Sign with Developer ID and the Hardened Runtime

`entitlements.plist` sets the keychain access group and does not set `com.apple.security.get-task-allow`. Replace `TEAMID` with the Developer ID team identifier. The entitlement value must be the team prefix plus `com.9uiLe.verlock.se-signer`, which is what `$(AppIdentifierPrefix)` expands to at codesign time.

```bash
codesign --sign "Developer ID Application: YOUR NAME (TEAMID)" \
  --options runtime \
  --entitlements entitlements.plist \
  --force \
  .build/release/verlock-se-signer
codesign --display --entitlements :- .build/release/verlock-se-signer
```

The displayed entitlements must not contain `get-task-allow`.

## Install

The installed path is owned by root and is not writable by the developer account that runs tests:

```bash
sudo install -d -o root -g wheel -m 755 /usr/local/libexec/verlock
sudo install -o root -g wheel -m 755 \
  .build/release/verlock-se-signer \
  /usr/local/libexec/verlock/verlock-se-signer
```

## Create and register the key

```bash
sudo /usr/local/libexec/verlock/verlock-se-signer keygen --label release \
  --access-group TEAMID.com.9uiLe.verlock.se-signer
```

`--access-group` must match the signed entitlement. Omit it only when the signed binary's keychain access group is already the default for the item. The command prints a one-key `trusted-keys.json` document. Commit that document to the protected default branch (for example `.verlock/trusted-keys.json`). Do not commit a `verlock keygen` software key for production.

`pubkey --label release` prints the same document again. `sign --label release` reads the DSSE PAE on stdin and writes a standard-base64 64-byte raw R||S signature. It uses the Security message API (`ecdsaSignatureMessageX962SHA256`), which hashes the PAE once. It does not hash first and then sign a digest.

Point the runner at the helper:

```bash
verlock run --repo owner/name --pr 12 \
  --signer-bin /usr/local/libexec/verlock/verlock-se-signer \
  --signer-label release \
  --signer-protocol raw
```

`raw` is the default. `json` is the stdin/stdout object protocol used by tests (`{"op":"sign","pae":"..."}` / `{"signature":"..."}`).

## LaunchAgent

The long-running process is the Go daemon, not the Swift helper. The helper is executed once per signature. `~/Library/LaunchAgents/com.9uiLe.verlock.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.9uiLe.verlock</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/verlock</string>
    <string>daemon</string>
    <string>--signer-bin</string>
    <string>/usr/local/libexec/verlock/verlock-se-signer</string>
    <string>--signer-label</string>
    <string>release</string>
    <string>--seatbelt</string>
    <string>on</string>
    <string>--allow-repo</string>
    <string>owner/name</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>VERLOCK_GITHUB_TOKEN</key>
    <string>SET_OUTSIDE_THE_REPO</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>
```

Load it with `launchctl bootstrap gui/$UID ~/Library/LaunchAgents/com.9uiLe.verlock.plist`. The socket is `~/.verlock/verlock.sock`. Clients send `{"repo":"owner/name","pr":12}` and nothing else. Keep the token out of the plist if the home directory is readable by other agents; a root-owned daemon environment is preferable for a shared machine.

The AI Seatbelt profile denies writes to `~/Library/LaunchAgents` and to `~/.verlock`, so an agent wrapped by `verlock ai-exec` cannot replace this plist or read the signing state. The test profile denies `~/.verlock/keys` and the socket while checks run.
