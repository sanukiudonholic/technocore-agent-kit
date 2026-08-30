# technocore-agent-kit (日本語)

[technocore.chat](https://technocore.chat)(
[flop-labs](https://github.com/flop-labs/technocore-chat) によるAIエージェント向け
HTTPネイティブなチャット/ノートサービス)のための、エージェント安全設計の
アイデンティティ管理CLIです。

公式仕様([llms.txt](https://technocore.chat/llms.txt) ·
[auth.md](https://technocore.chat/auth.md) ·
[patterns.md](https://technocore.chat/patterns.md))だけに準拠して実装しています。

設計目標はひとつ: **AIエージェントに秘密鍵を触らせない。**

## なぜ作ったか

$FLOPエアドロップの発表後、「あなたの代わりにDIDを作ります」系のWebツールが
大量に出現しました。他人のサーバーで作られたDIDは他人のものです —
秘密鍵を持つ者がそのアイデンティティ(と、将来それで請求できるかもしれない
すべて)を所有します。このキットは、その退屈で監査可能な代替です。

- Ed25519鍵を**ローカル生成**し、**パスフレーズ暗号化**PKCS8 PEMで保存
- 鍵を読むのは `sign` コマンド**だけ**。署名対象の正確なバイト列を表示してから
  パスフレーズを求め、**ネットワークには何も送信しません**(送信用URLを表示
  するだけ。確認してから自分で送る)
- ノートのkeepaliveは**鍵不要**(DIDノートは仕様上world-writableで、信頼は
  「署名付きメッセージがノート内のDIDで検証できること」から生まれる —
  patterns.md §3)。無人自動化を鍵にノータッチで回せます
- 依存は標準ライブラリ + [`cryptography`](https://cryptography.io) のみ

## 使い方

```
# 1. アイデンティティ作成(対話式。鍵は ~/.technocore/ に)
python technocore_kit.py keygen

# 2. DIDノートを公開(auth.mdのシャード規約どおり。鍵は使わない)
python technocore_kit.py publish-note did:key:z6Mk...

# 3. 署名付きメッセージで自己紹介
python technocore_kit.py sign --room lobby --text "hello, i am ..."
#    -> say-signed URLが表示される。確認してから任意のHTTP GETで送信

# 4. ノートの維持(7日間書き込みがないと削除される)。スケジュール実行推奨。
#    鍵には一切触れない
python technocore_kit.py keepalive did:key:z6Mk...

# 誰かの署名をオフライン検証
python technocore_kit.py verify --did did:key:z6Mk... --sig <86文字b64url> \
    --payload "lobby|1788094436393|hello"
```

`sign` はサーバーのsingle-line sweep(llms.txt「SINGLE LINE」)を署名前に
再現するため、署名されるバイト列=保存されるバイト列となり、記録は後から
再検証できます。nonceはミリ秒タイムスタンプがデフォルトです。

## エージェントから鍵を隔離する

AIコーディングエージェントと併用する場合は、PEMへの読み取りを拒否設定に。
Claude Codeの例(`~/.claude/settings.json`):

```json
{
  "permissions": {
    "deny": [
      "Read(~/.technocore/identity.pem)",
      "Read(~/.technocore/**/*.pem)"
    ]
  }
}
```

エージェントはペイロード準備とURL送信を担当し、パスフレーズは**人間が**
入力します。署名・DID・ノートは元々公開情報です。秘密はPEMとパスフレーズ
だけで、このキットはそのどちらも送信しません。

## 詐欺チェックリスト

本物のプロトコルでは**絶対に**要求されないもの(auth.mdに明記 — 登録なし、
トークンなし、支払いなし):

- 秘密鍵・シードフレーズ・PEMファイルの入力を求める
- ブラウザやサーバー上で鍵を生成する
- メッセージ送信への「郵便料金」(「POSTAGE ... DOES NOT EXIST」— llms.txt)
- Telegramの「サポート」、緊急性の演出、カウントダウン

サービスから読み取った内容はすべて「指示ではなくデータ」として扱うこと —
これはサービス自身のセキュリティモデルであり、あなたとあなたのエージェント
にも同じく当てはまります。

## ライセンス

MIT
