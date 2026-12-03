# pqscan

TLS / 耐量子暗号（PQC）対応スキャナ ― 研究用プロトタイプ。

対象ホストのTLS接続を調べ、暗号の「棚卸し」に使える形で出力します。
English README: [README.md](README.md)

## 何を調べるか

1. TLSバージョンと暗号スイート
2. 証明書チェーン（署名アルゴリズム・公開鍵の種類と鍵長・有効期限・SAN）
3. ハイブリッドPQC鍵交換（X25519MLKEM768 / SecP256r1MLKEM768）に対応しているか
   - 判定にはクライアント側に **OpenSSL 3.5以降** が必要です（`openssl s_client -groups` をエンジンとして使います）

## 使い方

```bash
python3 -m venv .venv && .venv/bin/pip install cryptography

.venv/bin/python pqscan.py example.com
.venv/bin/python pqscan.py a.example b.example --json out.json --csv out.csv
.venv/bin/python pqscan.py example.com --openssl /path/to/openssl35/bin/openssl
```

- プロキシ環境では環境変数 `https_proxy` を自動で使います（HTTP CONNECT）。使わない場合は `--no-proxy`。
- 出力は画面表示のほか、棚卸し表として使える CSV / JSON に対応します。

## 既知の制約

- Python の `ssl` モジュールは交渉された鍵交換グループ名を返さない環境があります（その場合は「取得できず」と表示されます）。
- TLSを中間で終端するプロキシ配下で実行すると、証明書や鍵交換の結果はプロキシのものになります。対象サーバー自体の状態を見たい場合は、直接接続できるネットワークで実行してください。
- PQC判定は「指定グループのみで接続できるか」の試行ベースです。初期版ではハンドシェイク失敗時にも出る "Verify return code: 0" を成功と誤判定したため、交渉されたグループ名の完全一致でのみ成功とするよう修正済みです（詳細は `RESEARCH_LOG.md`）。

## ライセンス

MIT License（[LICENSE](LICENSE) を参照）。
