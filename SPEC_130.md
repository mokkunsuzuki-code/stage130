Stage130 – Key Update / Re-Key (Key Epoch Design)

## 概要

Stage130 では、QSP (Quantum Safe Protocol) において  
**鍵更新（re-key / key epoch）** を導入し、以下の問題を根本解決する。

- out-of-order 配送による復号失敗
- 再送・ACK/NACK に伴う鍵消費ズレ
- 長時間セッションにおける鍵劣化リスク

本段階により、QSP は **実運用可能な量子安全通信プロトコル** へ進化する。

---

## 背景（Stage128 までの課題）

### 発見された問題

- QKD鍵は「消費順」に依存
- ネットワークは「到着順」が保証されない
- out-of-order / 再送が発生すると：
  - 暗号鍵参照がズレる
  - 復号不能
  - セッション切断が起きる

### 結論

- 再順序バッファ（ReorderBuffer）だけでは不十分
- **鍵参照をパケット順序から分離する設計**が必要

---

## Stage130 の設計方針

### 核となる思想

> **鍵は「時間（epoch）」で管理し、  
> パケットは「番号（seq）」で管理する**

- seq は配送・再送・再順序のため
- key_epoch は暗号鍵選択のため

両者を完全に分離する。

---

## Key Epoch 概念

### 定義

- `key_epoch`: 鍵世代番号（整数）
- 1 epoch = 1 本の暗号鍵
- epoch は単調増加

### 例

| key_epoch | 使用鍵 |
|----------|--------|
| 0 | QKD key #0 |
| 1 | QKD key #1 |
| 2 | QKD key #2 |

---

## フレーム構造の拡張

### Header 追加フィールド

+----------------+
| version |
| frame_type |
| stream_id |
| seq |
| key_epoch ★ |
| payload_len |
+----------------+

yaml
コードをコピーする

- `key_epoch` は暗号・復号時の鍵選択に使用
- seq とは独立

---

## 暗号処理フロー

### クライアント

1. 現在の `key_epoch` を取得
2. 対応する鍵で暗号化
3. フレームに `key_epoch` を明示的に付与
4. 送信

### サーバー

1. フレーム受信
2. `key_epoch` を参照
3. 該当鍵で復号
4. seq は再順序・再送制御にのみ使用

---

## 鍵更新（Re-Key）トリガー

以下のいずれかで `key_epoch++` を行う：

- 送信バイト数が閾値超過
- ACK/NACK による再送回数が閾値超過
- 一定時間経過
- 明示的な `KEY_UPDATE` フレーム受信

---

## KEY_UPDATE フレーム

### 目的
- クライアント・サーバー間で鍵世代を同期

### フレーム例（payload）

```json
{
  "type": "KEY_UPDATE",
  "next_key_epoch": 5,
  "reason": "byte_limit"
}
out-of-order / 再送との関係
同一 key_epoch 内であれば：

seq が前後しても復号可能

再送フレームも：

元の key_epoch を保持

鍵消費ズレは発生しない

セキュリティ効果
Forward Secrecy 強化

鍵寿命短縮による耐量子安全性向上

DoS / 再送攻撃耐性向上

Stage130 の位置付け
項目	状態
out-of-order	根本解決
再送制御	安定化
長時間通信	実用対応
QUIC相当性	高

次段階への接続
Stage131: マルチストリーム完全化

Stage132: PQC × QKD フォールバック設計

Stage133: QSP-QuantumSafe v2 API 公開

結論
Stage130 により QSP は：

「動く」プロトコルから

「壊れない」プロトコルへ

さらに「拡張できる」設計へ進化した

License
MIT License

Copyright (c) 2025 Motohiro Suzuki