# furoshiki 風呂敷

パッカーは実行ファイルを「風呂敷」で包むように中身を隠します。furoshiki は包みを開かずに、その包み方の特徴から中身が隠されているかを見抜くツールです。


Windows PE ファイルのパッカー/難読化を**静的に**検出する CLI です。
ファイルは読むだけで、実行・ロード・アンパックは一切しません。

## 使い方

```sh
uv sync
uv run furoshiki sample.exe            # 1 ファイル
uv run furoshiki -r ./samples -v       # ディレクトリを再帰、セクション表つき
uv run furoshiki -r ./samples --json   # JSON Lines 出力
uv run furoshiki -r ./samples --only-flagged --fail-score 60   # 60 点以上があれば exit 2
```

出力例:

```
PACKED     100/100  a.exe  [UPX]
    +45  FR002 Entry point matches packer stub: UPX pattern: 60 BE ?? ?? ?? ?? 8D BE ?? ?? ?? ??
    +40  FR001 Known packer section name: UPX section(s): UPX0, UPX1
    ...
```

## 設計

```
file ──► pe.parse() ──► PEInfo (純データ) ──► rules (14 個) ──► Finding[] ──► score / verdict
         pefile 依存                         pefile 非依存              加算, 上限 100
```

- `pe.py`: pefile で抽出し、`PEInfo` / `Section` に詰める (唯一 pefile に依存)
- `rules.py`: `PEInfo -> list[Finding]` の純粋関数。単体テストが容易
- `signatures.py`: セクション名、EP バイトパターン (`??` ワイルドカード)、ヘッダマーカー
- `rich.py`: Rich ヘッダの復号とチェックサム再計算
- `analyzer.py`: スコア合算と判定 (`clean` < 30 ≤ `suspicious` < 60 ≤ `packed`)
- `cli.py`: ファイル/ディレクトリ走査、テキスト/JSON 出力、CI 用 exit code

## ルール

| ID | 内容 | 点 |
|----|------|----|
| FR001 | 既知パッカーのセクション名 (UPX0, .aspack, .vmp0, .MPRESS1 …) | 40 |
| FR002 | エントリポイントのバイト列がパッカースタブに一致 | 45 |
| FR003 | ヘッダ領域に `UPX!` などのマーカー | 30 |
| FR010 | 高エントロピー (≥ 7.2) のセクション (.rsrc のみなら 8) | 25 |
| FR020 | EP がどのセクションにも属さない | 25 |
| FR021 | EP が書き込み可能セクションにある | 20 |
| FR022 | EP が最終セクションにある | 10 |
| FR023 | EP が実行不可セクションにある | 15 |
| FR030 | RWX セクション | 15 |
| FR031 | 実行可能なのにディスク上のサイズが 0 (展開先) | 20 |
| FR032 | 仮想サイズ合計が raw サイズ合計の 3 倍以上 | 10 |
| FR040 | インポートなし | 15 |
| FR041 | インポートが少なく LoadLibrary/GetProcAddress を含む | 20 |
| FR050 | 空/表示不能なセクション名 | 15 |
| FR051 | 非標準のセクション名 | 5 |
| FR060 | 高エントロピーのオーバーレイ | 10 |
| FR070 | TLS コールバックあり | 5 |
| FR080 | Rich ヘッダのチェックサム不一致 (ヘッダの改ざん・流用) | 15 |
| FR090 | .NET 難読化ツールの痕跡 (ConfuserEx, Dotfuscator, SmartAssembly, Babel, Agile.NET など) | 40 |

## 限界

- 静的なヒューリスティックなので誤検知・見逃しがあります。インストーラや
  署名つきファイル、圧縮リソースの多いファイルは点が上がりやすいです。
- `-v` では sha256 / imphash / Rich ヘッダの検証結果 / .NET かどうかも表示します。
- 現状は PE のみ (ELF/Mach-O 未対応)。
- シグネチャは代表的なものだけです。`signatures.py` に追記して拡張してください。

## 検体の扱い

実検体で試す場合は、ネットワークを切った隔離 VM 内で扱ってください。
テストは `tests/pe_builder.py` で合成した無害な PE だけを使っています。

## テスト

```sh
uv run pytest
```
