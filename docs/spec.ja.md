# Verlock 検証仕様（Step 1）

[English](spec.md) · [日本語 README](../README.ja.md)

この文書は `verlock verify` が実装する契約です。後の Mac ランナーは、この検証器が受け入れるバンドルを作らなければなりません。ホストされた検証サービスは説明しません。検証器はローカルプロセスで、通常は軽量な Linux の GitHub Actions ジョブです。

## 1. ポリシーファイル

パスは `.verlock/policy.yaml` です。検証器はそれを取得しません。呼び出し側が `--policy` を渡します。CI は、pull request の head ではなく、保護されたベースブランチのファイルを渡してください。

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

`examples/policy.yaml` は完全な有効ファイルです（Python の unit と Ruff、それに web の `exit-code/v1` ビルド）。

| フィールド | 規則 |
| --- | --- |
| `version` | 整数 `1`。 |
| `failOnEmptyMatch` | 真偽値 `true` または `false`。省略時の既定は `true`。 |
| `sensitivePaths` | glob のリスト。省略は例の既定リスト。明示したリストは既定を置き換えるので、残したい既定は書き出してください。 |
| `profiles` | ファイル順に 1 から 64 個の名前付きプロファイル。 |
| `profiles.<name>.paths` | 1 から 64 個の glob。 |
| `profiles.<name>.checks` | 1 から 32 個の検査。 |
| `id` | `^[a-z][a-z0-9-]{0,62}$`。プロファイル内で一意。 |
| `adapter` | `junit-xml/v1`、`ruff-json/v1`、または `exit-code/v1`。 |
| `command` | 空でない argv。引数は 1 から 32。シェル文字列は不可。 |
| `timeoutSeconds` | 1 から 86400 の整数。ポリシーダイジェストに記録する。Step 1 の検証器はプロセスを止めない。 |
| `report` | JUnit と Ruff ではワークスペース相対パスが必須。`exit-code/v1` では禁止。 |
| `require` | 下のしきい値。未知のキーは拒否。 |

検査の識別子は `profile/id` です（例: `python/unit`）。2 つのプロファイルがどちらも id `unit` を使えます。同じ修飾 id を二度出してはいけません。重複する YAML キー、アンカー、エイリアス、マージキー、2 つ目の文書、未知のフィールドは拒否します。整数は正規の 10 進（`0` または `[1-9][0-9]*`）です。真偽値は `true` と `false` だけです。YAML が真偽値や数として読む文字列は引用してください。

### Glob

- `/` を使います。バックスラッシュ、`..`、空のセグメントは拒否します。
- 先頭の `/` はリポジトリルートにパターンを固定します。ファイルシステムの絶対パスではありません。`/pyproject.toml` はそのルートファイルだけに一致します。
- `/` を含まないパターンは、どのディレクトリでもパスのベース名に一致します。`*.pbxproj` は `App/project.pbxproj` に一致します。`gradlew` は `gradlew` と `android/gradlew` に一致します。
- それ以外のパターンは、ルートからの相対パス全体に一致します。`**` は 0 個以上のセグメントです。`*` と `?` は 1 セグメントの中に留まります。
- `.github/**` は `.github` と、ルートの `.github` ディレクトリ以下すべてに一致します。`sub/.github/...` には一致しません。

### プロファイルの選択

呼び出し側は変更パスを渡します。リネームの両側と、削除の古いパスを含みます。プロファイルは、その glob のいずれかがそれらのパスのいずれかに一致すると一致します。必要な検査は、一致したプロファイルの和で、ポリシーの順です。

何も一致せず `failOnEmptyMatch` が true なら、検証は `empty-profile-match` で失敗します。false なら必要な集合は空で、バンドルに検査を含めてはいけません。

`--changed-files` が受け付けるもの:

- 1 行に 1 つの相対パス（`#` コメントと空行は無視）
- `git diff --name-status`（`M`、`A`、`D`、`T`、`R100`、`C100`、…）
- NUL で区切った同じレコード（`git diff --name-status -z`）
- `old => new` または `dir/{old => new}/file` と書いたリネーム

パスは `..` も制御文字もない相対 UTF-8 でなければなりません。不正なパスは、安全側に倒して失敗します（fail closed、`changed-files-invalid`）。

### ポリシーダイジェスト

署名された predicate の `policy.digest` は `sha256:` に、正規ポリシー JSON の SHA-256 の 16 進を足したものです。正規 JSON は構造体のフィールド順で、余分な空白はなく、HTML エスケープもしません（`&` は `&` のまま）。省略した既定は先に埋めます。そのため `failOnEmptyMatch: true` は省略したフィールドと一致し、省略した `sensitivePaths` は明示して書いた既定リストと一致します。

フィールド順:

1. ポリシー: `version`、`failOnEmptyMatch`、`sensitivePaths`、`profiles`。
2. プロファイル: `name`、`paths`、`checks`。
3. 検査: `id`（修飾なし）、`adapter`、`command`、`commandString`、`timeoutSeconds`、`report`、`require`。
4. JUnit の require: `exitCode`、`minExecuted`、`maxFailed`、`maxErrors`、設定したときだけの `maxSkipped`。
5. Ruff の require: `exitCode`、`maxViolations`。
6. exit-code の require: `exitCode`。

`commandString` は argv を空白で結んだものです。`^[A-Za-z0-9_@%+=:,./-]+$` に一致する引数はそのままコピーします。それ以外は単一引用符で包み、`'` は `'\''` に置き換えます。

require フィールドを省略したときの既定しきい値は、`exitCode` が 0、JUnit の `minExecuted` が 0、`maxFailed` が 0、`maxErrors` が 0、`maxSkipped` は無制限、Ruff の `maxViolations` が 0 です。空の JUnit を失敗させるなら `minExecuted: 1` を設定します。スキップを失敗させるなら `maxSkipped: 0` を設定します。

Verlock の既定の機密パス一覧が変わってもダイジェストを動かしたくない運用者は、`sensitivePaths` を明示してください。

## 2. 機密パス

変更ファイルが渡されたとき、すべてのパスを `sensitivePaths` と照合します。一致はレポートの `humanReview.required` を立て、Markdown では "Human review required" の節を出します。それだけでは `verlock verify` は終了コード 1 になりません。人が確認するよう求めるのは、リポジトリの CODEOWNERS またはレビュー規則です。Verlock の仕事は、一致を明らかにすることです。

変更ファイルが渡されないとき、レポートは機密パスのレビューを評価していないと言います。差分がきれいだとは主張しません。

既定のパターンは例の一覧です。`.verlock/**`、`.github/**`、`flake.nix`、`flake.lock`、`gradlew`、`*.gradle*`、`*.pbxproj`、`*.xcscheme`、`*.xctestplan`、`Package.swift` です。`flake.nix` と `flake.lock` を入れるのは、それらを変える pull request が、開発者の実行と後の検証ジョブのインストールを変えられるためです。

## 3. 証明バンドル

```text
bundle/
  attestation.json
  artifacts/checks/<profile>/<id>/report    # junit and ruff only
  artifacts/checks/<profile>/<id>/stdout
  artifacts/checks/<profile>/<id>/stderr
```

`attestation.json` は DSSE エンベロープです。成果物は通常ファイルでなければなりません。検証器は `O_NOFOLLOW` のあと `fstat` で開くので、シンボリックリンクはレポートを置き換えられず、検査と読み取りのあいだにファイルが上限を超えて大きくなることもできません。各ファイルは最大 20 MiB です。検証器が読むのは statement の正規名だけです（`checks/<profile>/<id>/report|stdout|stderr`）。`verlock sign` は、実行記録ファイル（run ファイル）のディレクトリを出るパスを拒否し、そこにあるシンボリックリンクも拒否します。

`verlock sign` はフィクスチャを書くものです。実行記録の終了、終了コード、ファイルをこの配置にコピーして署名します。`command` は実行しません。

### 実行記録（`verlock sign --run`）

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

パスは実行記録ファイル（run ファイル）からの相対です。`exit-code/v1` では `report` を省略します。`--changed-files` があるとき、検査 id は解決した集合と正確に一致しなければなりません。

## 4. DSSE と鍵

エンベロープのペイロード型は `application/vnd.in-toto+json` です。

署名はちょうど 1 つです。`keyid` が信頼ファイルの項目を選びます。未知の keyid は `unknown-key` です。署名はその鍵に対してだけ検査します。

署名されるメッセージは、生のペイロードバイトの DSSE 事前認証エンコーディングです。

```text
DSSEv1 <len(payloadType)> <payloadType> <len(payload)> <payload>
```

長さはバイト数の ASCII 10 進です。検証は、その正確なペイロードバイトをハッシュまたは検証します。JSON を解析して再び marshal することはしません。重複する JSON キーは、statement では署名検査のあと（`duplicate-json-key`）、エンベロープではその前に拒否します。

| アルゴリズム | 公開鍵 | 署名 |
| --- | --- | --- |
| `ecdsa-p256` | 非圧縮点 `04 \|\| X \|\| Y` の 65 バイト、標準 base64 | SHA-256(PAE) のあと ECDSA。64 バイトの raw `R \|\| S`。各 32 バイトのビッグエンディアン。`R` と `S` は `[1, n)`。High S は受け入れる。Secure Enclave / CryptoKit の `rawRepresentation` が検証できるようにするため。 |
| `ed25519` | 生の 32 バイト、標準 base64 | PAE バイト自体に対する Ed25519。事前ハッシュではない。64 バイト。 |

`keyid` は hex(SHA-256(`algorithm` + `"\n"` + 生の公開鍵)) です。信頼ファイルの `keyid` はその値と等しくなければなりません。

Step 2 の署名器は、PAE バイトを CryptoKit のメッセージ API（`signature(for:)`）に渡します。これは SHA-256 で一度ハッシュします。先にハッシュしてからメッセージ API も使わないでください。出すのは `rawRepresentation` であり、ASN.1 DER ではありません。Ed25519 はソフトウェア鍵とテスト用です。Secure Enclave の経路は P-256 です。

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

`notBefore` / `notAfter` は省略できる RFC3339 の瞬間です。窓の外は `key-validity` です。鍵は 1 から 128 個です。重複 keyid、未知のアルゴリズム、未知の JSON フィールドは拒否します。

`verlock keygen` は `private.key`（モード 0600）と `public.json` を書きます。秘密ファイルのラベルは `verlock-test-private-key-v1` で、取り出せるテスト秘密です。

## 5. Statement と predicate

Statement の `_type` は `https://in-toto.io/Statement/v1` です。

`predicateType` は `https://github.com/9uiLe/verlock/predicate/verify/v1` です。

`subject[0]` は証明するコミットです。

```json
{ "name": "gitCommit", "digest": { "sha1": "<40 lowercase hex>" } }
{ "name": "gitCommit", "digest": { "sha256": "<64 lowercase hex>" } }
```

40 文字のコミットは `sha1` を使います。64 文字のコミットは `sha256` を使います。16 進は `target.commitSHA` と一致します。残りの `subject[]` は、すべての成果物 `{ "name", "digest": { "sha256": "<64 lowercase hex>" } }` を一度ずつ並べます。`gitCommit` subject を省略したバンドルも受け入れるので、Step 1 のフィクスチャは検証し続けます。

predicate の版は `1` です。中身は次です。

| フィールド | 内容 |
| --- | --- |
| `target.commitSHA`、`target.baseSHA` | 40 または 64 の小文字 16 進。GitHub の SHA-1 オブジェクト id は 40 文字。SHA-256 の Git オブジェクト id は 64。 |
| `policy.digest` | 第 1 節のダイジェスト。 |
| `timestamps.startedAt`、`finishedAt`、`expiresAt` | RFC3339。`startedAt <= finishedAt < expiresAt <= finishedAt + 30 minutes`。 |
| `checks[].id` | 修飾した `profile/id`。 |
| `checks[].adapter` | ポリシーのアダプタ。 |
| `checks[].command` | ポリシーの argv。 |
| `checks[].commandString` | 第 1 節で解決したコマンド文字列。 |
| `checks[].reportPath` | ポリシーの `report` パス。exit-code では `""`。 |
| `checks[].termination` | `normal`、`timeout`、`signal`、または `start-failure`。 |
| `checks[].exitCode` | `normal` は 0..255。`signal` は 1..127。`timeout` と `start-failure` は `-1`。 |
| `checks[].startedAt`、`finishedAt` | バンドルの窓の中。 |
| `checks[].artifacts[]` | `name`、`role`（`report`、`stdout`、`stderr`）、`size`（バイト）、`sha256`（64 の小文字 16 進）。 |

predicate は合否ビットも報告件数も持ちません。検証器は、渡された成果物のバイトとポリシーからそれらを計算し直します。

`verlock sign` は `expiresAt` を `finishedAt` の 30 分後にします。検証器の時計が `startedAt` または `finishedAt` より 5 分を超えて遅れているときは、バンドルをメタデータ不正（`metadata-invalid`）として拒否します。検証器の時計が `expiresAt` 以降なら、結果は `expired` です。

## 6. アダプタ

すべてのアダプタは `termination: normal` と、`require.exitCode`（既定 0）に等しい `exitCode` を要求します。`timeout`、`signal`、`start-failure` は、レポートが成功に見えても `termination` で失敗します。署名された終了は署名者からの観察です。Step 1 のソフトウェア鍵はその観察を証明しません。レポートのバイトはそれでも独立に評価します。

### `junit-xml/v1`

- `DOCTYPE`、実体宣言、XML 指令を拒否します（`junit-xxe`）。外部実体は解決しません。
- 20 MiB 超、深さ 32 超、整形式でない文書を拒否します（`junit-parse`）。
- 葉の `<testcase>`（別の testcase を含まない testcase）を数えます。件数に `tests`、`failures`、`errors`、`skipped` 属性は使いません。
- それらの属性が `<testsuite>` または `<testsuites>` にあれば、その要素の部分木の葉の件数と等しくなければなりません（`junit-attribute-mismatch`）。`tests` はスキップしたケースを含みます。
- 識別子は `classname` と name です。重複は失敗します（`junit-duplicate-id`）。name がないと解析に失敗します。
- `skipped` と `failure` または `error` の両方があるケースは拒否します。
- 実行数は、葉のケースからスキップしたケースを引いた数です。
- `executed < minExecuted` は `junit-min-executed`。
- `failed > maxFailed` は `junit-max-failed`。
- `errors > maxErrors` は `junit-max-errors`。
- `maxSkipped` が設定され `skipped > maxSkipped` なら `junit-max-skipped`。

終了コード 0 で実行数が 0 のときは、`minExecuted` が 1 以上なら失敗します。終了コード 0 ですべてのテストがスキップされたときは、`junit-min-executed` と、設定していれば `junit-max-skipped` で失敗します。

### `ruff-json/v1`

ファイルはオブジェクトの JSON 配列 1 つでなければなりません。重複キーは `duplicate-json-key` です。配列でないもの、オブジェクトでない要素、後続データは `ruff-parse` です。

空、または空白だけのファイルは `ruff-empty` です。`[]` は違反 0 で、`maxViolations` が 0 なら許します。各オブジェクトが 1 件の違反です。Ruff が足す未知フィールドも含みます。`violations > maxViolations` は `ruff-max-violations` です。

### `exit-code/v1`

レポートファイルはありません。検査が記録するのは正常終了と、設定した終了コードだけです。テストが走ったとは主張しません。

## 7. 検証手順

1. `--policy` を解析してダイジェストする。不正なポリシーは `policy-invalid`。
2. `--trust` を解析する。
3. `--changed-files` があれば解析し、プロファイルを解決し、機密パスの一致を記録する。
4. `attestation.json` を読み、生のペイロードに対する DSSE 署名を検証する。失敗したら止める。本体を証拠にしない。
5. 誤ったペイロード型、statement 型、predicate 型を拒否する。
6. ポリシーダイジェスト、コミット、ベース、期限、コマンド、アダプタ、レポートパス、必要な検査集合を比較する。
7. 必要な各検査について、成果物の名前、役割、サイズ、SHA-256 をファイルと `subject` と比較する。不一致ならレポートを評価しない（差し替えたファイルが合格できないようにする）。
8. 一致したバイトにアダプタを実行する。

終了コードは、0 が合格、1 が失敗（標準出力にレポート、標準エラーに `verlock: fail`）、2 が不正なフラグです。Markdown の標準出力は `$GITHUB_STEP_SUMMARY` に追記して安全です。

レポートの notice は次のいずれかです。文面はこのとおりです。

- `Signature and bundle content were verified offline. Current PR mergeability and freshness were not queried.`
- `The signature is valid, but bundle content failed verification. Current PR mergeability and freshness were not queried.`
- `The signature or bundle was not accepted. Current PR mergeability and freshness were not queried.`

### 理由コード

| コード | いつ |
| --- | --- |
| `policy-invalid` | ポリシー YAML がない、空、または拒否された。 |
| `trust-invalid` | 信頼ファイルが拒否された。 |
| `changed-files-invalid` | 変更パスの一覧が不正。 |
| `bundle-unreadable` | `attestation.json` を読めない。 |
| `envelope-invalid` | DSSE の JSON の形が違う。 |
| `duplicate-json-key` | オブジェクトがキーを繰り返す。 |
| `payload-type` | `payloadType` が `application/vnd.in-toto+json` でない。 |
| `statement-invalid` | ペイロードが厳密な statement でない。 |
| `statement-type` | `_type` が in-toto Statement v1 の URI でない。 |
| `predicate-type` | `predicateType` が Verlock の URI でない。 |
| `signature-invalid` | 署名が、選んだ鍵と生のペイロードに一致しない。 |
| `unknown-key` | `keyid` が信頼ファイルにない。 |
| `key-validity` | 鍵が `notBefore` / `notAfter` の外。 |
| `metadata-invalid` | 時刻、終了、ダイジェストが許された形でない。 |
| `expired` | `now >= expiresAt`。 |
| `policy-digest` | 署名されたダイジェストが `--policy` のダイジェストでない。 |
| `commit-sha` | `commitSHA` が `--expected-sha` と一致しない。 |
| `base-sha` | `baseSHA` が `--expected-base` と一致しない。 |
| `command-mismatch` | argv または `commandString` がポリシーと違う。 |
| `adapter-mismatch` | `adapter` がポリシーと違う。 |
| `report-path` | `reportPath` がポリシーと違う。 |
| `missing-check` | 必要な検査がない。 |
| `extra-check` | 検査が必要な集合にない。 |
| `duplicate-check` | 同じ検査 id が statement に二度ある。 |
| `empty-profile-match` | プロファイルが一致せず `failOnEmptyMatch` が true。 |
| `artifact-missing` | 指定された成果物がない、または通常ファイルでない。 |
| `artifact-size` | ファイル長が `size` と違う、または 20 MiB を超える。 |
| `artifact-digest` | SHA-256 が predicate または subject と違う。 |
| `artifact-set` | 名前、役割、または subject の集合がアダプタの集合と正確に一致しない。 |
| `termination` | 終了が `normal` でない。 |
| `exit-code` | 終了コードがポリシーの `exitCode` でない。 |
| `junit-parse` | JUnit XML が空、構造が敵対的、または整形式でない。 |
| `junit-xxe` | DOCTYPE または実体宣言がある。 |
| `junit-attribute-mismatch` | スイートの要約属性が葉の testcase と一致しない。 |
| `junit-duplicate-id` | 2 つの葉の testcase が識別子を共有する。 |
| `junit-min-executed` | 実行数が `minExecuted` 未満。 |
| `junit-max-failed` | 失敗が `maxFailed` を超える。 |
| `junit-max-errors` | エラーが `maxErrors` を超える。 |
| `junit-max-skipped` | スキップが `maxSkipped` を超える。 |
| `ruff-parse` | Ruff JSON がオブジェクトの配列 1 つでない。 |
| `ruff-empty` | Ruff ファイルが空。`[]` は空ではない。 |
| `ruff-max-violations` | 配列のオブジェクトが `maxViolations` を超える。 |

信頼できない文字列（testcase 名、失敗メッセージ、Ruff のメッセージ）は Markdown でエスケープし、テキストでは改行を除きます。`--format json` では JSON エスケープします。

## 8. GitHub Actions

`verlock gha-verify` は Actions の入口です。pull request はチェックアウトせず、git フックも実行しません。再利用可能ワークフローは `.github/workflows/verify-reusable.yml` です。呼び出し例は `examples/workflows/verlock-verify.yml` です。運用手順、信頼モデル、任意の Check Run は [github-actions.ja.md](github-actions.ja.md) です。

コマンドは次を行います。

1. GitHub API から pull request またはコミットを読む。
2. `.verlock/policy.yaml` と `.verlock/trusted-keys.json` を、pull request の head ではなくリポジトリのデフォルトブランチから読む。
3. `GET /repos/{owner}/{repo}/pulls/{n}/files` から変更パスを読む。リネームの以前の名前を含む。コミット対象は compare API を使う。
4. `refs/verlock/pr-<N>` または `refs/verlock/sha-<SHA>`（または `--bundle-ref`）の tarball を取得し、新しいディレクトリに展開する。
5. 第 7 節のオフライン手順を、`--expected-sha` を head SHA、`--expected-base` をベース SHA にして実行する。変更ファイル一覧は常に渡すので、成功した評価は `verified-pass` または `verified-needs-human-review` である。
6. Markdown のサマリーを書く。ワークフローはそれを `$GITHUB_STEP_SUMMARY` に追記する。

終了コード 1 は `failed-verification` です。取得できなかったバンドル、ポリシー、信頼ファイルを含みます。`verified-needs-human-review` は終了コード 0 で、機密パスと試行履歴を示します。それがマージを止めるかは、リポジトリのレビュー規則が決めます。

抜き打ちと、リリースまたは高リスクの変更向けのフル CI は、運用者の方針のままです。この検証器の一部ではありません。

## 9. 判定

`verlock verify` はレポートを次のちょうど 1 つに分類します。

| 判定 | いつ | 終了 |
| --- | --- | --- |
| `verified-pass` | 署名と中身が合格し、変更ファイルを評価し、機密パスに一致しなかった。 | 0 |
| `verified-needs-human-review` | 同じで、変更パスの少なくとも 1 つが `sensitivePaths` に一致した。 | 0 |
| `offline-verified` | 署名と含まれた検査が合格し、変更ファイルが渡されなかった。 | 0 |
| `failed-verification` | 署名またはバンドルの中身が拒否された。 | 1 |

テキスト、Markdown、JSON、プロセスの終了コードは、すべての判定を扱います。新しい判定は、それらのハンドラのコンパイルエラーです。人手レビューが失敗した検証を隠すことはありません。

## 10. 試行履歴

`verlock run` が作ったバンドルは `predicate.attempts` を含められます。

| フィールド | 規則 |
| --- | --- |
| `scope` | `pr` または `sha`。 |
| `repo` | `owner/name`。 |
| `pullRequest` | `pr` では必須。`sha` では無い。 |
| `commitSHA` | 実行の head（40 または 64 の小文字 16 進）。コミットが不明なら空。 |
| `count` | 試行の合計。`history` から落ちたものも含む。 |
| `failures` | 失敗、エラー、または後の試行が始まったときまだ `running` だった試行。 |
| `history` | 直近最大 64 件。終わった各項目は RFC3339 の時刻と、結果 `passed`、`failed`、`error`、`running` を持つ。 |

`attempts` が無いのは有効です（Step 1 のフィクスチャ）。あるオブジェクトが規則に合わなければ `metadata-invalid` です。件数は署名された観察です。検証器はそれを出力し、合否のビットにはしません。

`policy.blobSHA` があるとき、それはデフォルトブランチのポリシーの Git blob id です（40 または 64 の小文字 16 進）。オフライン検証器はそれを再取得しません。

## 11. ローカルランナー

`verlock run --repo owner/name` は `--pr N` または `--sha`（40 または 64 の小文字 16 進）を取り、両方は指定できません。呼ぶのは GitHub API であり、ローカルのチェックアウトではありません。

1. デフォルトブランチ、pull request の head とベース、またはデフォルトブランチに対する三点比較を取得します。
2. 変更パスを取得します。リネームの古いパスを含みます。300 ファイルを返す compare は、安全側に倒して失敗します（fail closed）。
3. デフォルトブランチの `.verlock/policy.yaml` と、その blob SHA を取得します。
4. `GET /repos/{owner}/{repo}/tarball/{sha}` を呼びます。

展開は、絶対パス、`..`、ハードリンク、特殊ファイル、対象がツリーの外へ出るシンボリックリンク、圧縮 256 MiB 超、非圧縮 1 GiB 超、または 100000 エントリ超のアーカイブ、64 MiB 超のファイルを拒否します。GitHub の単一の最上位ディレクトリは除きます。setuid ビットは残しません。

解決したポリシーコマンドは `exec.Command` の argv で実行します。シェルはありません。環境は許可リストです。`PATH`、ワークスペースの `HOME`、`CFFIXED_USER_HOME`、`GRADLE_USER_HOME`、`TMPDIR`、`GIT_CONFIG_GLOBAL=/dev/null`、`GIT_CONFIG_NOSYSTEM=1`、`GIT_CONFIG_SYSTEM=/dev/null`、任意の `DEVELOPER_DIR`、任意の `USER` です。タイムアウトは `timeout`、終了コードは `-1` になります。起動の失敗、または取り込む出力が 20 MiB を超えると `start-failure` になります。macOS では `--seatbelt auto` または `on` が argv の前に `sandbox-exec -f <test profile>` を付けます。

試行台帳は `~/.verlock/ledger/pr/<owner>/<name>/<n>.json` または `.../sha/<owner>/<name>/<sha>.json` です。バンドルは `--out` または `~/.verlock/bundles/...` に書きます。`--publish-ref` は `refs/verlock/...` に一致しなければならず、検査中のチェックアウトからではなく、新しいリポジトリから強制更新します。

## 12. デーモンソケット

`verlock daemon` は、モード `0600` の Unix ソケットに bind します。そのパスがシンボリックリンクなら拒否します。1 要求は 1 つの JSON オブジェクトで、最大 4096 バイトです。未知のフィールドは置けません。

```json
{"repo":"owner/name","pr":12}
{"repo":"owner/name","sha":"<40 or 64 lowercase hex>"}
```

`pr` と `sha` のちょうど一方を設定します。応答は `{"ok":true,"bundlePath":"...","commitSHA":"...","baseSHA":"...","keyID":"...","outcome":"passed"}` または `{"ok":false,"error":"..."}` です。

## 13. Seatbelt プロファイル

`verlock seatbelt-profile` は SBPL を出力します。パスは絶対で、制御文字は拒否し、引用符の中の `"` と `\` はエスケープします。AI プロファイルは `(allow default)` から始まり、verlock のホームに対する `file-read*`、`file-write*`、`file-write-create`、`file-write-unlink` を拒否します。パスが `/Users` の下なら、`/System/Volumes/Data` にそのパスを足したものも拒否します。`~/Library/LaunchAgents` 以下への書き込みと、`lsopen`、`appleevent-send`、`job-creation` を拒否します。テストプロファイルは `keys` ディレクトリと制御ソケットを拒否し、ソケットパスへの `network-outbound` と `network-bind` を含みます。

`verlock ai-exec -- command...` は、macOS では AI プロファイルを `sandbox-exec` に適用し、それ以外では終了コードは 2 です。
