# 研究ログ

## 2026-12-03 MVP 初版

- `pqscan.py` 初版を作成。機能: TLS接続情報、証明書チェーン解析（cryptography）、
  ハイブリッドPQC鍵交換の対応判定（OpenSSL 3.5 の s_client をエンジンに使用）、
  CSV / JSON 出力、HTTP CONNECT プロキシ対応。
- PQC判定エンジン用に OpenSSL 3.5.4 をソースからビルドした
  （`~/workspace/tools/openssl35/`、所要約5分半）。システム標準は 3.0.13 で ML-KEM 非対応。
  - 注意: このビルドは openssl.cnf の配置が通常と異なるため、使う際に `OPENSSL_CONF=/dev/null` が必要な場合がある。
- ローカル検証（s_server を相手にしたエンドツーエンド）:
  - OpenSSL 3.5 サーバー → X25519MLKEM768=OK（対応）と正しく判定。
  - OpenSSL 3.0 サーバー → 両グループ NG（未対応）と正しく判定。
  - 途中で誤判定を1件修正: ハンドシェイク失敗時でも s_client は "Verify return code: 0" を出すため、
    成功判定は "Negotiated TLS1.3 group:" 行のグループ名一致のみに変更した。
- このVMから外部サイトをスキャンすると、出口プロキシがTLSを終端するため結果はプロキシ側のものになる
  （google.com の証明書が有効期間1975–4096の合成証明書として観測された）。
  外部サイトの実測は直接接続できる環境で行うこと。

## 次の候補

- 通常接続で交渉されたグループ名の取得（Python ssl の制約回避: s_client の通常接続出力から拾う）
- 対象リストのファイル読み込み、並行スキャン
- GitHub での公開（ライセンス決定、英語README）
