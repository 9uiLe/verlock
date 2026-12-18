# セキュリティ

[English](SECURITY.md)

## 脆弱性の報告

疑わしい脆弱性は、[GitHub Security Advisory](https://github.com/9uiLe/verlock/security/advisories/new) で非公開に報告してください。未修正の脆弱性について公開の issue を開かないでください。実際に使えるシークレット（秘密情報）、秘密鍵、顧客データは報告に含めないでください。

影響するコミットまたは版、影響、再現に足る詳細を書いてください。

## 検証器が捉えること

署名の偽造、差し替えまたは切り詰められたレポート、バンドルからのパス脱出、XML 外部実体、人が見ないまま pull request で変わったポリシーまたはツールチェインのファイルは対象です。Verlock が止めると主張しない場合は README を見てください。すでに開発者として動く人による敵対的な改ざんを含みます。

## 依存

Go モジュールが依存するのは `gopkg.in/yaml.v3` v3.0.1 だけです。ランナー、デーモン、Seatbelt 生成器、ソフトウェア署名器はそのモジュールにあります。Swift の Secure Enclave ヘルパーは別プログラムで、Linux バイナリにはリンクしません。`govulncheck` を含む開発ツールは `flake.nix` の Nix シェルから来て、`verlock` バイナリにはリンクしません。CI は `go.mod` の Go で `go vet`、`go test -race`、`govulncheck ./...` を実行します。

デーモンの GitHub トークンはデーモンプロセスに留まります。ソケット要求はそれを設定できず、検査プロセスは受け取りません。ユーザー情報を埋め込んだ公開 URL は拒否します。

GitHub Actions の検証器は、ピンした `9uiLe/verlock` のコミットをチェックアウトし、ポリシー、信頼鍵、変更パス、`refs/verlock` のバンドルを API から読みます。pull request のコードはチェックアウトしません。ジョブのトークンは読み取り専用です。Check Run や pull request コメントは、運用者の GitHub App の仕事であり、このバイナリの資格情報ではありません。[docs/github-actions.ja.md](docs/github-actions.ja.md) を見てください。

`go.mod` が Go 1.26.12 を選ぶのは、Go 1.26.10 で GitHub クライアントから到達する `net/http` の指摘を `govulncheck` v1.11.0 が出さないようにするためです。Nix のピンは 4 システムのシェルのために nixos-26.05 のままです。CI は `go.mod` の版を入れます。
