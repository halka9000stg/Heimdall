# Heimdall 現行仕様

HTTP ファイルアップロードを RFC 9421 HTTP Message Signatures で守り、
sshd の `authorized_keys` で検証する。名前はビフレストの番人 Heimdall から。

German backronym: HTTP-Eingang mit Identitätsprüfung,
Message-Signatur, Datei-Annahme und Limitierter Leitung。

## CLI

### サーバ

    hd serve [--port 8004] [--root <dir>]
             [--authorized-keys <file>]

- `--port`: 使用するポート。デフォルトは 8004。
- `--root`: 書き込み先のルートディレクトリ。デフォルトは `~/storage/shared`。
- `--authorized-keys`: authorized_keys ファイル。デフォルトは `~/.ssh/authorized_keys`。

### クライアント

    hd put [--key <private-key>] <url> <local-file>

- `--key`: 署名に使う、暗号化されていない OpenSSH Ed25519 秘密鍵。
  デフォルトは `~/.ssh/id_ed25519`。
- リモートパスは URL のパスである。

例:

    hd put http://<host>:8004/Code/Lastiore/lib/core.base.dart \
        lib/core.base.dart

## 認証プロファイル

`Authorization` ヘッダを1つ用いる。

    Authorization: Signature keyId="<SHA256 fingerprint>",
          algorithm="ed25519",created=<unix seconds>,signature="<base64>"

署名は `@method`、`@path`、`content-digest` (本文の SHA-256) に対する
RFC 9421 の signature base を覆う。タイムスタンプが 300 秒以上ずれている
場合は拒否する。検証には `authorized_keys` 中の ssh-ed25519 鍵を用い、
一致する鍵がなければ 403 を返す。

Ed25519 の署名・検証は自前実装である (BigInt による曲線演算と
pointycastle の SHA-512)。pointycastle に Ed25519 署名器がないためで、
RFC 8032 のテストベクタで確認済みである。
