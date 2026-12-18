# macOS の Secure Enclave 署名器

[English](macos-setup.md) · [日本語 README](../README.ja.md)

`verlock-se-signer` は Secure Enclave に取り出せない P-256 鍵を作り、`verlock verify` が検査する DSSE の事前認証バイトに署名します。鍵は `privateKeyUsage` で作り、Touch ID は要求しません。後の署名はプロンプトを出しません。最初の `keygen` はキーチェーンのプロンプトを出すことがあります。

Linux CI はこのパッケージをビルドしません。ソースは Secure Enclave の呼び出しを `os(macOS)` の後ろに置き、制御の流れを明示します。

## ビルド

`macos/verlock-se-signer` で、macOS 13 以降の Xcode または Swift 5.9 ツールチェインを使います。

```bash
swift build -c release
```

バイナリは `.build/release/verlock-se-signer` です。

## Developer ID と Hardened Runtime で署名する

`entitlements.plist` はキーチェーンのアクセスグループを設定し、`com.apple.security.get-task-allow` は設定しません。`TEAMID` を Developer ID のチーム識別子に置き換えてください。entitlement の値は、チーム接頭辞に `com.9uiLe.verlock.se-signer` を足したもので、codesign 時に `$(AppIdentifierPrefix)` が展開される値です。

```bash
codesign --sign "Developer ID Application: YOUR NAME (TEAMID)" \
  --options runtime \
  --entitlements entitlements.plist \
  --force \
  .build/release/verlock-se-signer
codesign --display --entitlements :- .build/release/verlock-se-signer
```

表示された entitlement に `get-task-allow` が含まれていてはいけません。

## インストール

インストール先は root が所有し、テストを実行する開発者アカウントからは書けません。

```bash
sudo install -d -o root -g wheel -m 755 /usr/local/libexec/verlock
sudo install -o root -g wheel -m 755 \
  .build/release/verlock-se-signer \
  /usr/local/libexec/verlock/verlock-se-signer
```

## 鍵を作って登録する

```bash
sudo /usr/local/libexec/verlock/verlock-se-signer keygen --label release \
  --access-group TEAMID.com.9uiLe.verlock.se-signer
```

`--access-group` は署名した entitlement と一致させてください。署名済みバイナリのキーチェーンアクセスグループが、その項目の既定とすでに同じときだけ省略します。コマンドは、鍵が 1 つの `trusted-keys.json` を出力します。その文書を保護されたデフォルトブランチへコミットします（例: `.verlock/trusted-keys.json`）。本番用に `verlock keygen` のソフトウェア鍵をコミットしないでください。

`pubkey --label release` は同じ文書を再度出力します。`sign --label release` は標準入力から DSSE の PAE を読み、標準 base64 の 64 バイト raw R||S 署名を書きます。Security のメッセージ API（`ecdsaSignatureMessageX962SHA256`）を使い、PAE を一度ハッシュします。先にハッシュしてからダイジェストに署名することはしません。

ランナーをヘルパーに向けます。

```bash
verlock run --repo owner/name --pr 12 \
  --signer-bin /usr/local/libexec/verlock/verlock-se-signer \
  --signer-label release \
  --signer-protocol raw
```

`raw` が既定です。`json` はテストが使う、標準入出力のオブジェクト形式のプロトコルです（`{"op":"sign","pae":"..."}` / `{"signature":"..."}`）。

## LaunchAgent

長く動かすプロセスは Go のデーモンであり、Swift ヘルパーではありません。ヘルパーは署名のたびに一度実行します。`~/Library/LaunchAgents/com.9uiLe.verlock.plist`:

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

`launchctl bootstrap gui/$UID ~/Library/LaunchAgents/com.9uiLe.verlock.plist` で読み込みます。ソケットは `~/.verlock/verlock.sock` です。クライアントは `{"repo":"owner/name","pr":12}` だけを送ります。ホームディレクトリをほかのエージェントが読めるなら、トークンを plist に入れないでください。共有マシンでは root 所有のデーモン環境の方がよいです。

AI の Seatbelt プロファイルは `~/Library/LaunchAgents` と `~/.verlock` への書き込みを拒否するので、`verlock ai-exec` で包んだエージェントはこの plist を置き換えたり、署名の状態を読んだりできません。テストプロファイルは、検査の実行中に `~/.verlock/keys` とソケットを拒否します。
