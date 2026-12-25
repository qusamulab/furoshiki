<p align="center">
  <img src="docs/images/hero.webp" alt="筆文字の furoshiki と、朱の日輪を背にした青海波の風呂敷包み" width="100%">
</p>

<h1 align="center">furoshiki 風呂敷</h1>

<p align="center">
  <b>包みを解かずに、包み方を調べる。</b><br>
  Windows・Linux・macOS・Android・iOS の実行ファイル向け、パッカー・難読化の静的検出ツール
</p>

<p align="center">
  <a href="README.md">English</a> · <b>日本語</b>
</p>

実行ファイルをパックすると、中身を静的に調べにくくなります。furoshiki はファイルを実行したり、
パックを解除したりせずに、ヘッダーやセクション名などからパックの兆候を調べます。
判定と一緒に、その根拠となったルールと点数を表示します。

- **5つの形式に対応:** PE、ELF、Mach-O（ユニバーサルを含む）、APK、IPA
- **理由が分かる点数:** どの点数にも、該当したルールと根拠を表示
- **CI で使いやすい:** JSON Lines、SARIF、終了コード、前回との比較、GitHub Action
- **類似検体の調査:** 同じパッカーのファイルを探す YARA ルールを生成
- **AI アシスタント連携:** 指定したフォルダーだけを読み取る MCP サーバー

## はじめ方

[uv](https://docs.astral.sh/uv/) が必要です。インストールせずに試せます。

```sh
uvx --from git+https://github.com/qusamulab/furoshiki furoshiki sample.exe --lang ja
```

`furoshiki` コマンドとしてインストールする場合:

```sh
uv tool install git+https://github.com/qusamulab/furoshiki
furoshiki -r ./samples --lang ja
```

### パック前後を比較する

リポジトリのルートで、[テスト用ファイル](tests/fixtures/README.md)と、そのファイルを UPX でパックしたものを比較できます。以下は出力の抜粋です。

```sh
furoshiki tests/fixtures/pe/cli-64.exe tests/fixtures/pe/cli-64.upx.exe --lang ja
```

```text
異常なし         0  tests/fixtures/pe/cli-64.exe  · PE 64-bit
パック済み      100  tests/fixtures/pe/cli-64.upx.exe  · PE 64-bit · UPX
   +45  FR002  エントリポイントのパターン一致  UPX pattern: 53 56 57 55 48 8D 35
   +40  FR001  既知のパッカーのセクション名   UPX section(s): UPX0, UPX1
```

同じプログラムでも、UPX でパックすると点数が 0 から 100 に上がります。
[点数](#点数の見方)が示すのはパックの兆候の強さです。ファイルの安全性は判断できません。

## よく使うコマンド

| やりたいこと | コマンド |
|--------------|----------|
| セクションやハッシュまで詳しく見る | `furoshiki sample.exe -v` |
| 疑わしいファイルだけ表示 | `furoshiki -r ./samples --only-flagged` |
| 共有用のレポートを作る | `furoshiki -r ./samples -f html -o report.html --lang ja` |
| ZIP や TAR の中を調べる | `furoshiki --archives bundle.zip` |
| パック済みのファイルがあればビルドを失敗させる | `furoshiki -r dist/ --fail-score 60` |
| 前回より悪化したときだけ失敗させる | `furoshiki -r dist/ --baseline old.jsonl --fail-on-new` |
| 類似ファイルを探す YARA ルールを作る | `furoshiki -r ./samples -f yara -o hunt.yar` |
| ルールの意味を調べる | `furoshiki --explain FR002` |
| ローカルの Web 画面で調べる | `furoshiki --web --lang ja` |

### HTML レポート

JavaScript も外部リソースも使わない、1つのファイルです。`--lang ja` で日本語になります。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/report-dark.webp">
  <img src="docs/images/report-light.webp" alt="判定ごとの件数と、ファイル・点数・パッカーの一覧を表示した HTML レポート">
</picture>

## 点数の見方

該当したルールの点数を合計します（上限 100）。

| 点数 | 判定 | 意味 |
|------|------|------|
| 0〜29 | 異常なし（`clean`） | パックの兆候がほとんどない |
| 30〜59 | 要確認（`suspicious`） | 兆候があり、詳しい確認が必要 |
| 60〜100 | パック済み（`packed`） | 中身が隠されている強い兆候がある |

**高い点数は悪意の証明ではなく、「異常なし」も安全の証明ではありません。**
正規のソフトウェアもパックされることがあります。インストーラーなどは点数が上がりやすいため、
NSIS や PyInstaller のような既知のツールは、レポートに名前を表示します。

## 詳しい情報（英語）

- [使い方](docs/usage.md): オプション、設定ファイル、出力形式、GitHub Actions
- [点数とルール](docs/rules.md): 全ルールと既知の制限
- [MCP サーバー](docs/mcp.md): 設定方法、ツール、安全性
- [設計と開発](docs/development.md): 構成、テスト、形式の追加方法

## 安全のために

furoshiki はファイルを読み取るだけですが、信頼できない入力の解析には常にリスクが伴います。
本物のマルウェアは、ネットワークを切った隔離環境の仮想マシンで解析してください。
