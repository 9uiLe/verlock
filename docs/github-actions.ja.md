# GitHub Actions

[English](github-actions.md) · [日本語 README](../README.ja.md)

Verlock の検証器は、再利用可能ワークフローと `verlock gha-verify` です。ジョブは署名済みバンドルと、保護されたポリシーおよび信頼鍵のコピーを読みます。テスト一式は再実行せず、pull request のコードも実行しません。

Verlock のサーバーはありません。検証者は GitHub Actions です。

## Verlock を導入する

1. デフォルトブランチに `.verlock/policy.yaml` を置きます。[`examples/policy.yaml`](../examples/policy.yaml) は有効なファイルです。このリポジトリ自身のポリシーは [`.verlock/policy.yaml`](../.verlock/policy.yaml) で、Go ファイル、`go.mod`、`go.sum` が変わったときに `go vet ./...` と `go test -race ./...` を実行します。`failOnEmptyMatch` は false なので、文書だけの pull request の検査集合は空です。機密パスは人手を求めます。
2. デフォルトブランチに `.verlock/trusted-keys.json` を置きます。登録するのは `verlock-se-signer keygen` が出力する公開鍵です。実 pull request に `verlock keygen` のソフトウェア鍵を登録しないでください。ファイル形式は [spec.ja.md](spec.ja.md) です。
3. 開発者のマシンで検査を実行し、孤立 ref にバンドルを公開します。

```bash
export VERLOCK_GITHUB_TOKEN=...   # リポジトリへの contents: write。フラグではない
verlock run \
  --repo owner/name --pr 12 \
  --signer-bin /usr/local/libexec/verlock/verlock-se-signer \
  --signer-label release \
  --publish-remote https://github.com/owner/name.git \
  --publish-ref refs/verlock/pr-12
```

リモート URL にトークンを含めないでください。pull request のないコミットでは `refs/verlock/sha-<SHA>` を公開し、`--sha` を渡します。ref は置き換わります。レビュー担当者がマージするブランチではありません。

4. [`examples/workflows/verlock-verify.yml`](../examples/workflows/verlock-verify.yml) を、導入先リポジトリの `.github/workflows/verlock-verify.yml` にコピーします。`uses` の SHA は、確認した `9uiLe/verlock` の 40 文字のコミットに置き換えます。そのコミットには `.github/workflows/verify-reusable.yml` がなければなりません。例は、ワークフローを追加したコミット `669c309e9c562d0b4e51a59da2b9ea388e4bc60c` をピンしています。スカッシュマージはその SHA を残さないので、依存する前に、確認した 40 文字のマージコミットに置き換えてください。

呼ばれたワークフローは同じコミット（`9uiLe/verlock` の `job.workflow_sha`）をチェックアウトし、`verlock` をビルドして `verlock gha-verify` を実行します。1 つのピンがワークフローの文面とバイナリを覆います。別の入力でバイナリを別のコミットに向けることはできません。

`verlock gha-verify` は次を行います。

- GitHub API から pull request（または `--sha`）を読む
- リポジトリの**デフォルトブランチ**から `.verlock/policy.yaml` と `.verlock/trusted-keys.json` を読む
- `GET /repos/{owner}/{repo}/pulls/{n}/files` から変更ファイル一覧を読む（コミット対象は compare API を使い、300 ファイルに達すると安全側に倒して失敗します（fail closed））
- Git refs API で `refs/verlock/pr-<N>` または `refs/verlock/sha-<SHA>` を解決し、そのコミットの tarball を取得して、git フックを実行せずに展開する
- オフライン検証器を実行し、Markdown を標準出力に書く

ワークフローはその Markdown を `$GITHUB_STEP_SUMMARY` に追記します。

呼び出し側で設定できる入力です。

| 入力 | 意味 |
| --- | --- |
| `bundle_ref` | `refs/verlock/...` の ref。空なら上の pull request またはコミットの ref を選ぶ。 |
| `sha` | 40 または 64 文字の小文字 16 進コミット。イベントが `pull_request` でないときだけ使う。 |

`pull_request` では、再利用可能ワークフローはイベントから pull request 番号を取ります。`sha` は無視するので、イベントが pull request のあいだ、呼び出し側の入力で検査を古いコミットへ向け直せません。

フォークの投稿者は、上流リポジトリへ `refs/verlock/pr-N` を push できません。ベースリポジトリへ書ける人がバンドルを公開します。ワークフローはそれを読むだけです。

## 判定

| 判定 | ジョブ | サマリーが示すもの |
| --- | --- | --- |
| `verified-pass` | 終了コード 0 | 署名、ポリシー、コミット、レポートが合格し、機密パスには一致しません。 |
| `verified-needs-human-review` | 終了コード 0 | 同じ合格に加え、一致した機密パスと署名された試行履歴を示します。 |
| `offline-verified` | 終了コード 0 | 検査は合格していますが、変更ファイル一覧は評価していません。`gha-verify` は常に一覧を要求するので、この判定は一覧が渡されなかったことを意味します。 |
| `failed-verification` | 終了コード 1 | 署名またはバンドルの中身が拒否されたか、ポリシー、信頼鍵ファイル、ファイル一覧、バンドル ref を取得できませんでした。 |

`verified-needs-human-review` は合格です。人が確認するよう求めるのは、機密パスに対する CODEOWNERS またはルールセットです。サマリーはパスと試行履歴（`count`、`failures`、記録された各結果）を示します。履歴は署名された観察であり、合否のビットではありません。

`failed-verification` は終了コード 1 です。機密パスへの一致は、失敗した署名を隠しません。失敗した署名を、レビュー待ちの合格としては報告しません。

取得の失敗は次の `gha-verify` コードです。`verlock verify` の理由コードではありません。

| コード | いつ |
| --- | --- |
| `source-unavailable` | pull request、compare、変更ファイル一覧、またはデフォルトブランチのポリシーを読めなかった。 |
| `trust-unavailable` | デフォルトブランチから `.verlock/trusted-keys.json` を読めなかった。 |
| `bundle-unavailable` | `refs/verlock/...` の ref またはその tarball を読めなかった。 |
| `bundle-invalid` | tarball に通常ファイルの `attestation.json` がない。 |

## セキュリティモデル

検証ジョブの `GITHUB_TOKEN` は `contents: read` と `pull-requests: read` です。チェックアウトは `persist-credentials: false` です。すべての Action は 40 文字の SHA にピンします。GitHub のコンテキストは `env:` を通してだけ `run:` に入ります。

ジョブがチェックアウトするのは、`job.workflow_sha` の `9uiLe/verlock` です。呼び出し側の `uses:` が指定したコミットです。pull request の head、マージコミット、`github.sha` はチェックアウトの ref ではありません。呼び出し側リポジトリの `actions/checkout` はステップにありません。

Go ツールチェインは go.dev の公式 1.26.12 アーカイブで、展開前にピンした SHA-256 と照合します。検証器は依存キャッシュもビルドキャッシュも復元しないので、pull request の中身がキャッシュ経由で検証バイナリに影響することはありません。

ポリシーと信頼鍵は、リポジトリ API が返したデフォルトブランチ名を `ref` にした contents API の読み取りです。pull request が `.verlock/policy.yaml` や `.verlock/trusted-keys.json` を編集しても、ジョブが検証するバイトは変わりません。それらのパスは機密なので、サマリーは人に見るよう言います。署名されたポリシーダイジェストは、デフォルトブランチのファイルと一致しなければなりません。開発者が実行したあとでデフォルトブランチが動くと、再実行するまで `policy-digest` で失敗します。

変更パスは pulls の files API から来ます。リネームの古い名前を含みます。pull request の中の一覧は、その応答を置き換えられません。

バンドル ref は 1 コミットの tarball として取得します。`git` は呼ばないので、バンドルコミットやランナーイメージのチェックアウトにあるフックは実行されません。展開は、行き先の外へ出るパスを拒否します。検証器はそのあと `attestation.json` と、指定された成果物だけを開きます。

使うイベントは `pull_request` です。トークンは書けません。フォークでは、そのイベント用に GitHub が選んだワークフローファイルが動きます。pull request は導入先リポジトリの**呼び出し側**ワークフローを編集できるので、`.github/**` は `sensitivePaths` に入れ、必須のレビュー担当者を付けてください。再利用可能ワークフローの本体はピンした SHA のままです。

`pull_request_target` と `workflow_run` は特権イベントです。デフォルトブランチのワークフローとして動き、書き込みを与えられるトークンを持てます。それらのイベントで `github.event.pull_request.head.sha` や `github.event.workflow_run.head_sha` をチェックアウトすると、そのトークンで信頼できないコードを実行します。Verlock のワークフローはそれらのイベントを使いません。head SHA のチェックアウトを、それを包むワークフローに足さないでください。

`job.workflow_sha` は github.com 上の、呼ばれたワークフローのコミットです。GitHub Enterprise Server では使えません。その値が空、または 40 文字の小文字 16 進でないとき、このワークフローは安全側に倒して失敗します（fail closed）。

## Check Run と pull request コメント

ステップサマリーが組み込みの結果です。追加の権限は要りません。

Check Run や pull request コメントを出すには書き込みトークンが要ります。そのトークンは検証ジョブに置かず、`verlock` バイナリにも置きません。Verlock はジョブが実行するコマンドのままです。GitHub App の鍵は持たず、コメントを出すために待つ Verlock のサービスもありません。

コメントが欲しい運用者は、リポジトリ権限を次だけにした GitHub App を足せます。

- Check Run を作るなら Checks の読み書き
- コメントするなら Pull requests の読み書き
- リポジトリを読むなら Contents の読み取り

App を導入先リポジトリにインストールします。App id と秘密鍵は運用者自身の秘密ストアに置きます。別のジョブ、または運用者が実行するプログラムが、それらを installation トークンに交換して check を作ります。そのジョブにはほかを与えないでください。とくに、pull request をチェックアウトせず、installation トークンを pull request 由来のスクリプトに渡さないでください。

同じ考えのサーバーレスな形は、デフォルトブランチに置く `workflow_run` ワークフローです。「Verlock verify」が完了したときに動き、`checks: write` と `pull-requests: write` の既定 `GITHUB_TOKEN` を使います。`github.event.workflow_run.conclusion` を読みます。`github.event.workflow_run.head.sha` はチェックアウトしてはいけません。Verlock はそのワークフローを同梱しません。書き込み権限を持った瞬間、読み取り専用の検証器ではなくなり、後の編集の誤りが、人がコピーするツールの中に入ります。公開側は App の資格情報のそば、運用者のリポジトリに置き、検証器は読み取り専用のままにしてください。

検証ジョブは `failed-verification` で終了コード 1 になるので、コメントなしでブランチ保護がそのジョブを必須にできます。`verified-needs-human-review` は緑のままです。機密パスのレビューは別に必須にしてください。

## 抜き打ちは運用者の方針

抜き打ち CI とリリース向けのフル CI は検証の一部ではありません。署名済みバンドルは、開発者のマシンがポリシーのコマンドを実行したと言います。その後のマシンを見張りはせず、GitHub で一式を再実行もしません。GitHub がいつ一式を実行するかは、各リポジトリが決めます。

`9uiLe/verlock` は [`.github/workflows/spot-check.yml`](../.github/workflows/spot-check.yml) で決めます。そのファイルはこのリポジトリの開発用ワークフローです。導入先リポジトリは実行せず、再利用可能検証器も呼びません。`github.repository` が `9uiLe/verlock` でなければ実行を拒否します。

サンプラーは `verlock ci-plan` です。次のいずれかなら一式を実行します。

- `workflow_dispatch` で force 入力がある（既定）
- タグの push
- デフォルトブランチへの push
- 変更パスが、ベースブランチのポリシーの機密パターンと、このリポジトリの組み込み一覧（`.verlock/**`、`.github/**`、`flake.nix`、`flake.lock`、`go.mod`、`go.sum`、`macos/**`）の和に一致する
- head コミットの末尾 8 桁の 16 進を 100 で割った余りが、サンプル割合（ワークフローでは 20）未満

ほかの pull request は一式を飛ばし、最後の `result` ジョブは成功します。検査を必須にしても、すべての pull request を race detector に通す必要はありません。一式は `go vet ./...`、`go test -race ./...`、`govulncheck ./...`、`verlock workflow-check`、`nix flake check` です。

`govulncheck` は `.verlock/policy.yaml` ではなく、そのワークフローに置きます。ローカルの証明が実行するのは `go vet` と `go test -race` です。脆弱性データベースはコードが変わらなくても変わるので、このリポジトリが再実行する場所は抜き打ちです。

導入先リポジトリは形をコピーできます。ゲートジョブ、割合またはパスの規則、タグとデフォルトブランチでは常に実行、意図したスキップを緑にする `result` ジョブです。割合とパス一覧はそのリポジトリの選択です。Verlock は課しません。

## ピン、権限、Nix のピン

`.github/workflows` と `examples/workflows` のワークフローは `verlock workflow-check` が検査します。`uses` は許可した Action の 40 文字 SHA でなければなりません。`run` ブロックに `${{` を含めてはいけません。`permissions` は `contents: read`、検証ジョブでは `pull-requests: read` です。`pull_request_target` と `workflow_run` は拒否します。`actions/checkout` は `persist-credentials: false` を設定し、チェックアウトの `ref` 式は `${{ job.workflow_sha }}` でなければなりません。

`go.mod` は Go 1.26.12 を要求します。Actions のワークフローは go.dev から公式の Go 1.26.12 アーカイブを取得し、SHA-256 を検証して `RUNNER_TEMP` に展開します。ランナーイメージは 1.26.12 をキャッシュしておらず、setup-go は取得とキャッシュに数秒を使っていたためです。`flake.nix` は nixpkgs の `nixos-26.05` を追うので、シェルは `x86_64-darwin` でもビルドできます。そのピンの Go は 1.26.10 です。プログラムが GitHub クライアントを呼ぶと、`govulncheck` は 1.26.10 で到達可能な `net/http` の指摘を出し、1.26.12 がそれを直します。そのため、そのピンが動くまで `nix develop` は CI より 1 パッチ遅れることがあります。CI は `go.mod` に従います。モジュール依存は `gopkg.in/yaml.v3` v3.0.1 のままです。
