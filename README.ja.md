# Verlock

[English](README.md)

開発者は自分の Mac でテストを実行し、pull request に署名付きの証明を付けます。軽量な Linux の GitHub Actions ジョブが、その証明を自分で確認します。ジョブはテスト一式を再実行しません。署名、ポリシー、コミット、レポートのバイトを確認し、レビュー担当者が読める合否を出します。

常時起動の検証サーバーはありません。検証者は GitHub Actions です。

## 構成

| コンポーネント | 役割 |
| --- | --- |
| `verlock verify` | オフラインの検証器です。GitHub には問い合わせません。 |
| `verlock run`、`verlock daemon` | ローカルランナーです。`run` は GitHub API から pull request を取り、デフォルトブランチのポリシーを実行してバンドルに署名します。`daemon` は同じ対象を Unix ソケットで受けます。 |
| `macos/verlock-se-signer` | Mac の署名器です。取り出せない Secure Enclave の P-256 鍵を使います。 |
| `verlock gha-verify` | 再利用可能ワークフローが実行するコマンドです。デフォルトブランチのポリシーと信頼鍵ファイル、API から得た pull request の変更ファイル、`refs/verlock/pr-N` のバンドルを使います。 |

Mac では、テストプロセスを Seatbelt で包めます。Linux CI は検証器、モック GitHub に対するランナー、Seatbelt 生成器を実行します。Swift ヘルパーはコンパイルしません。

案内: [検証仕様](docs/spec.ja.md)、[macOS の準備](docs/macos-setup.ja.md)、[GitHub Actions](docs/github-actions.ja.md)、[脆弱性の報告](SECURITY.ja.md)。

## 合格が意味すること

`verlock verify` がバンドルを受け入れるのは、次がすべて成り立つときです。

- DSSE 署名が、検証器に渡した信頼鍵ファイルの鍵と一致する。
- 署名されたペイロードが Verlock の predicate を持つ in-toto Statement v1 であり、JSON に重複キーがない。
- ポリシーダイジェスト、コミット SHA、ベース SHA、解決済みコマンド文字列、成果物のサイズと SHA-256 が一致する。
- 変更ファイルが要求する検査がすべてあり、余分な検査がない。
- 各検査が正常終了し、ポリシーが求める終了コード（指定がなければ 0）である。
- レポートアダプタが成果物のバイトを読み直し、ポリシーのしきい値を満たす。バンドル内の合否フラグは見ません。

このコマンドは、GitHub に問い合わせていないことを毎回明示します。合格は、pull request がマージできること、head が最新であること、ベースブランチが動いていないことを意味しません。

## Verlock が保証しないこと

Verlock は、同一 UID の開発者マシン上での敵対的な改ざんに対する 100% の保証ではありません。

すでに開発者として動ける人やエージェントは、次ができます。

- CoreSimulator や ADB のような共有デバイスサービスに干渉する。
- 署名プロセスが読む前に、pull request のビルドスクリプトやテストコードを空洞化し、レビュー担当者が思っているプログラムとは別のものをレポートに書かせる。
- 署名鍵を使えるなら、プロセス終了について偽る。`verlock keygen` / `verlock sign` の鍵は、テスト用に取り出せるソフトウェア鍵です。本番の境界ではありません。

抜き打ち CI と、高リスクやリリース向けのフル CI は Verlock の外です。いつ走らせるかは各リポジトリの運用者が決めます。Verlock はそれらを置き換えません。このリポジトリ自身のサンプラーは [`.github/workflows/spot-check.yml`](.github/workflows/spot-check.yml) で、[docs/github-actions.ja.md](docs/github-actions.ja.md) にあります。このサンプラーは verlock 自身の開発にだけ使います。導入先リポジトリはそのワークフローを実行しません。

設計上のほかの限界:

- 検証器は、渡されたポリシーと信頼鍵ファイルを信頼します。`verlock gha-verify` は両方をデフォルトブランチから読みます。pull request が `.verlock/` や CI 設定を編集すると、人手レビューが必要だと報告します。それだけでは署名の失敗ではありません。
- 終了ステータスは署名された観察です。レポートの中身（JUnit、Ruff JSON）は検証器が改めて評価します。`exit-code/v1` は、テストが走ったことの証明ではありません。
- 検査は 1 つの head コミットと 1 つのベースコミットについてです。マージコミットは証明せず、実行終了から 30 分で期限切れになります。

## 構成図

```mermaid
flowchart LR
  mac["Developer Mac: verlock run"] --> ref["refs/verlock/pr-N"]
  pin["Pinned verlock commit"] --> job["GitHub Actions: verlock gha-verify"]
  api["GitHub API: default-branch policy and trust, pull request files"] --> job
  ref --> job
  job --> summary["Step summary: verified-pass, verified-needs-human-review, or failed-verification"]
```

Mac では、`macos/verlock-se-signer` が Secure Enclave 内の取り出せない P-256 鍵で署名し、軽い Seatbelt 規則が AI エージェントとテストプロセスを包みます。ヘルパーは DSSE の事前認証エンコーディングを SHA-256 で一度だけ署名し、64 バイトの raw R||S を出します。準備は [docs/macos-setup.ja.md](docs/macos-setup.ja.md) です。Actions 側は [docs/github-actions.ja.md](docs/github-actions.ja.md) です。ジョブがチェックアウトするのは、ピンした Verlock のコミットであり、pull request ではありません。

## 判定の契約

検証と実行の結果は、真偽値ではなく閉じた直和型です。`verlock verify` は `verified-pass`、`verified-needs-human-review`、`offline-verified`、`failed-verification` のいずれかです。`verlock gha-verify` はその判定か、取得できなかった結果を返します。取得できなかった結果は `failed-verification` です。プロセスの終了状態は `exited`、`timed out`、`signaled`、`start failed` です。表示と終了コードは、すべての場合にハンドラを実装します。新しい結果を足すと、各消費者がそれを示すまでビルドが失敗します。

すでに検査した事実は、検査したパッケージだけが発行する証明値です。解析済みポリシー、信頼鍵ファイルと照合した署名、取得した GitHub ツリー、完了したローカル実行です。後段はその値を受け取るので、未検証のデータを誤って渡せません。ポリシー照合、レポート評価、判定の選択、Seatbelt のテキストは純粋です。GitHub、tar の展開、プロセス、Unix ソケット、Swift ヘルパー、バンドルの書き込みは境界に置きます。

人手レビューが必要な合格の終了コードは 0 のままです。機密パスへの一致は報告します。署名の失敗ではありません。`offline-verified` は、バンドルの検査は合格し、変更ファイルの一覧が渡されなかったため、プロファイル選択を評価していないことを意味します。

## バンドルを検証する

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

| 終了コード | 意味 |
| --- | --- |
| 0 | 合格です。機密パスと試行履歴を示す `verified-needs-human-review` を含みます。 |
| 1 | `failed-verification` です。レポートが理由コードを示します。 |
| 2 | フラグが不正です。 |

- `--format markdown` は GitHub Actions のジョブサマリー用です。テスト名と失敗メッセージはエスケープします。
- `--format json` は同じ結果を機械向けに出します。
- `--now` はテスト用に時計を上書きします。CI では設定しないでください。
- `--changed-files` はファイル一覧、`git diff --name-status`、または NUL 区切りの `-z` 形式です。リネームは両方のパスを数えます。削除は古いパスを数えます。このフラグがないときも、署名と含まれている各検査は確認し、プロファイル選択は評価していないと言います。

`--policy` と `--trust` は、pull request の head ではなくデフォルトブランチから取ってください。`verlock gha-verify` はそれを自分で行います。

完全なスキーマ、ダイジェスト、アダプタ、理由コードは [docs/spec.ja.md](docs/spec.ja.md) です。[`examples/policy.yaml`](examples/policy.yaml) は有効なポリシーです。

## ローカルで検査を実行する

`verlock run` が GitHub API に求めるものは次です。

- pull request、またはデフォルトブランチとのコミット比較
- デフォルトブランチの `.verlock/policy.yaml` とその blob SHA
- 対象コミットの tarball

ローカルの `.git` ディレクトリは読みません。tarball はシンボリックリンクとパストラバーサルを検査して展開します。実行するのはポリシーの argv だけで、`exec` と明示した環境を使います。`HOME` は実行ワークスペース、`CFFIXED_USER_HOME` は実際のホーム、`GRADLE_USER_HOME` と `TMPDIR` はワークスペース、Git の設定は `/dev/null` です。`GITHUB_TOKEN` は検査プロセスに渡しません。

各試行は `~/.verlock` に記録し、署名する predicate にコピーします（`attempts.count`、`attempts.failures`、直近の履歴）。検証器はその履歴を表示し、合否はレポートのバイトで判断します。クラッシュした試行は、次の実行でエラーとして記録します。

```bash
export VERLOCK_GITHUB_TOKEN=...   # または GITHUB_TOKEN。フラグではない
verlock run \
  --repo owner/name --pr 12 \
  --key .verlock/test-keys/private.key \
  --out verlock-bundle
```

| フラグまたはモード | 動作 |
| --- | --- |
| `--key` | ソフトウェアのテスト用署名器です。 |
| `--signer-bin X --signer-label L` | 外部の署名器です。Mac では `--key` の代わりに使います。ランナーは `X pubkey --label L` と `X sign --label L` を呼びます（`internal/cli/run.go`）。例は `--signer-bin /usr/local/libexec/verlock/verlock-se-signer --signer-label release` です。 |
| `--seatbelt auto` | macOS では `sandbox-exec` で検査を包みます。Linux では何もしません。 |
| `--seatbelt on` | 同じように包みます。Linux では失敗します。 |
| `--publish-ref refs/verlock/pr-12` | その git ref をバンドルで置き換えます。リモート URL にトークンを含めません。トークンは askpass ヘルパー経由で Git に渡します。 |

`verlock daemon` は Unix ソケット（既定は `~/.verlock/verlock.sock`、モード 0600）で待ち、`{"repo","pr"}` または `{"repo","sha"}` だけを受けます。未知のフィールドと 4096 バイトを超える本体は拒否します。クライアントはコマンド、ポリシーのパス、合格ビットを選べません。

## Seatbelt

`verlock seatbelt-profile --kind ai` は、既定の動作を許すプロファイルを出します（Xcode、シミュレータ、Gradle、ネットワークはそのまま動きます）。`~/.verlock` の読み取り、書き込み、作成、削除を拒否し、`/System/Volumes/Data/Users/...` の表記と、ディレクトリ自体の削除も含みます。`~/Library/LaunchAgents` への書き込み、`lsopen`、`appleevent-send`、`job-creation` も拒否します。

`verlock seatbelt-profile --kind test` は `~/.verlock/keys` と制御ソケットを拒否します。ランナーはそのプロファイルを書き、macOS では `sandbox-exec -f profile -- <policy argv>` を exec します。

```bash
verlock ai-exec -- cursor-agent
```

`ai-exec` は macOS が必要です。Linux ではコマンドを実行せず、終了コードは 2 です。

## テスト鍵とフィクスチャのバンドル

`verlock keygen` と `verlock sign` は、テストとデモがバンドルを作るためのものです。取り出せるソフトウェア鍵を書きます。ファイルには Secure Enclave 鍵ではないと書かれています。`sign` はテストを実行せず、実行記録と指定したファイルを包みます。

```bash
verlock keygen --alg ecdsa-p256 --out .verlock/test-keys
verlock sign \
  --key .verlock/test-keys/private.key \
  --policy .verlock/policy.yaml \
  --run run.json \
  --changed-files changed.txt \
  --out verlock-bundle
```

`run.json` は各検査について、修飾 id（`python/unit`）、終了状態（`normal`、`timeout`、`signal`、`start-failure`）、終了コード、stdout、stderr、アダプタが必要なときはレポートへのパスを示します。フィールドは仕様を見てください。

実 pull request のリポジトリ信頼鍵として、`keygen` の秘密鍵を登録しないでください。登録するのは `verlock-se-signer keygen` が出力する公開鍵です。[docs/macos-setup.ja.md](docs/macos-setup.ja.md) を見てください。

## 開発

開発ツールは Nix で入れます。リポジトリのルートで次を実行します。

```bash
nix develop
```

`flake.nix` は `aarch64-darwin`、`x86_64-darwin`、`x86_64-linux`、`aarch64-linux` に `devShells.default` を用意します。シェルには Go、`golangci-lint`、`gopls`、`gotools`、`govulncheck`、`git` があります。`flake.lock` は nixpkgs の `nixos-26.05` をピンします。これは `x86_64-darwin` をほかの 3 システムと一緒にまだビルドする、最新の安定ブランチです。両方の flake ファイルは既定の機密パスです。それらを編集する pull request は人手レビューが必要だと報告されます。

シェルの中で次を実行します。

```bash
go vet ./...
go test -race ./...
govulncheck ./...
```

`go.mod` は Go 1.26.12 を要求します。GitHub Actions はその版を入れ、`govulncheck` v1.11.0 を実行します。現在の nixos-26.05 のピンがまだ出す Go 1.26.10 は、ランナーが `http.Client` を呼ぶと到達可能な `net/http` の指摘があり、1.26.12 がそれを直します。そのため、そのピンが動くまで `nix develop` は CI より古いパッチを出すことがあります。CI は `go.mod` に従います。モジュール依存は `gopkg.in/yaml.v3` v3.0.1（MIT と Apache-2.0）だけで、これが現行リリースです。`NOTICE` と `THIRD_PARTY/yaml.v3/LICENSE` を見てください。DSSE と両方の署名アルゴリズムは Go 標準ライブラリを使い、P-256 署名は raw R||S のままです。

脆弱性の報告は [SECURITY.ja.md](SECURITY.ja.md) の手順に従います。

## ライセンス

Apache-2.0 です。[LICENSE](LICENSE) を見てください。
