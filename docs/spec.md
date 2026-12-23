# Heimdall 仕様

ファイルシステムへのアクセスを、認証付きで提供するサーバと、そのクライアント。
名前はビフレストの番人 Heimdall から。

German backronym: HTTP-Eingang mit Identitätsprüfung,
Message-Signatur, Datei-Annahme und Limitierter Leitung。

## プロトコル

http (HTTP), ssh (SSH), ws (WebSocket), dav (WebDAV) の4プロトコルで進行する。
ftp 相当の操作 (アップロード、ダウンロード、一覧、削除、リネーム、
ディレクトリ作成) はこの4プロトコルでカバーできるため、ftp は独立
プロトコルとして載せない。

認証は各プロトコルの一般的方法による。http については後述の
RFC 9421 HTTP Message Signatures による認証プロファイルを用いる。

デフォルト値は現行仕様のデフォルト値のことである
(port 8004、root `~/storage/shared`、authorized-keys `~/.ssh/authorized_keys`、
クライアント鍵 `~/.ssh/id_ed25519`)。

ターゲットの URI スキームは基本的には file スキームである。ただし
スキームのない普通のパス形式も URI 型が解釈できるため問題ない。

## ロック

ロックはファイルシステム自体のものを用い、サーバ側で保持する。
メモリ管理における C ではなく Rust のような仕様とし、所有は
接続・セッションに紐付き、切断で自動解放される。`hd free` は
明示的な早期解放である。

## CLIコマンド

キーファイルは各コマンドで指定されればそれを用い、次いで紐付けで指定されて入ればそれを用い、双方ない場合はデフォルトを用いる。

### サーバ用

- `hd serve <id> [--ssh|dav|ws|http] [--port <port>] [--root <dir>] [--authorized-keys <file-uri>]`: 一つのサーバをローンチする。プロトコルフラグを複数立てることは違反である。プロトコルフラグ(の冒頭ハイフンを除いた部分)およびデフォルト値はHTTP。
- 又は`hd serve --crs <file-uri>`: レシピファイル(後述のCRS)を指定して、その内容に基き一括してローンチする。
- `hd serve`のエイリアスとして`hdd`がある。オプションや引数は同じ。

### クライアント用 (操作系)

- `hd list <id> [--key <private-key>] <fs-target-uri>`: ターゲットがディレクトリである場合、傘下にあるファイルシステムエンティティをリスト表示する。リンクである場合、リンク先を示す。ファイルである場合、fileコマンドと似たような情報を表示する。
- `hd meta <id> [--key <private-key>] <fs-target-uri>`: ターゲットの作成日時、最終更新日時、権限などメタ的情報を表示する。ターゲットがディレクトリの場合、再帰的に傘下にあるファイルシステムエンティティのサイズを合計し、リンクの場合はリンク先のサイズをそのサイズとする。
- `hd lock <id> [--key <private-key>] [--share] <fs-target-uri>`: ターゲットを独占ロック(ライトロック)する。`--share`フラグのある場合は共有ロック(リードロック)。
- `hd free <id> [--key <private-key>] <fs-target-uri>`: ターゲットのロックを解放する。
- `hd put <id> [--key <private-key>] [--enc <encoding>] <fs-target-uri> ((<data> (--b|h))|(--i <fs-from-uri>))`: ターゲットをファイルとして書き込む。無い場合は作成され、ある場合は上書きされる(ディレクトリである場合はエラーとなる)。エンコーディングはメタ情報であり、省略時はバイナリとして扱われる。データは`b` (base64)または`h` (hex)で載せ、応当するフラグを付ける(省略時のデフォルトはbase64)。
- `hd add <id> [--key <private-key>] [--enc <encoding>] <fs-target-uri> ((<data> (--b|h))|(--i <fs-from-uri>))`: ターゲットをファイルとして書き込む。無い場合は作成され、ある場合は末尾に追記される(ディレクトリである場合はエラーとなる)。エンコーディングはメタ情報であり、省略時はバイナリとして扱われる。データは`b` (base64)または`h` (hex)で載せ、応当するフラグを付ける(省略時のデフォルトはbase64)。
- `hd get <id> [--key <private-key>] [--enc <encoding>] <fs-target-uri> <fs-to-uri>`: ターゲットをファイルとして読み込む。無い場合は作成され、ある場合は上書きされる(ディレクトリである場合はエラーとなる)。エンコーディングはメタ情報であり、省略時はバイナリとして扱われる。
- `hd rm <id> [--key <private-key>] <fs-target-uri>`: ターゲットを削除する。
- `hd mv <id> [--key <private-key>] <fs-target-uri> <fs-to-uri>`: ターゲットを移動する。

### クライアント用 (Git系)

`hd gnew <id> [--key <private-key>] <git-dir-uri> [<git-remote-uri> [--push git-remote-push-uri]]`: 新しいGitリポジトリをつくる。リモートURIの指定なき場合はinit、指定あればclone。
- `hd pull <id> [--key <private-key>] <git-dir-uri> [--force]`: プルする
- `hd push <id> [--key <private-key>] <git-dir-uri>`: プッシュする
- `hd commit <id> [--key <private-key>] <git-dir-uri> <message>`: コミットする
- `hd gstat <id> [--key <private-key>] <git-dir-uri>`: Gitステータスを表示する
- `hd stage <id> [--key <private-key>] <git-dir-uri> <target-uri>`: ファイルをステージする
- `hd unstage <id> [--key <private-key>] <git-dir-uri> <target-uri>`: ファイルをステージ解除する
- `hd mkbc <id> [--key <private-key>] <git-dir-uri> <name>`: ブランチを作成する
- `hd rmbc <id> [--key <private-key>] <git-dir-uri> <name>`: ブランチを削除する
- `hd lsbc <id> [--key <private-key>] <git-dir-uri>`: ブランチ一覧を表示する
- `hd swbc <id> [--key <private-key>] <git-dir-uri> <to-name>`: ブランチを移動する(未コミット変更は記憶される)
- `hd glog <id> [--key <private-key>] <git-dir-uri> [--lim <limit-count>]`: Gitログを表示する
- `hd gdiff <id> [--key <private-key>] <git-dir-uri> <git-target-uri-a> <git-target-uri-b>`: Git-diffを表示する


### クライアント用 (接続系)

- `hd remote add <id> <host> [--port <port>] [--key <private-key>]`: リモート(サーバ)情報を紐付ける。同じIDの場合は上書き
- `hd remote delete <id>`: リモート(サーバ)情報の紐付けを削除する
- `hd remote show <id>`: リモート(サーバ)情報の紐付けを表示する
- `hd remote list`: 紐付けられたリモート(サーバ)のIDをリスト表示する
- `hd ssh login <id> [--key <private-key>]`: SSH接続としてサーバにログインする
- `hd ssh logout <id> [--key <private-key>]`: SSH接続としてサーバにログアウトする
- `hd ping <id> [--key <private-key>]`: サーバにpingする
- `hd stat <id> [--key <private-key>]`: サーバのステータス情報を表示する

### 共通 (冗談系)

- `hd massage <id>`: 通信相手(サーバ/クライアント)所有者をマッサージする
- `hd do418 <id>`: 通信相手(サーバ/クライアント)所有者にお茶を淹れる
- `hd do2324 <id>`: 通信相手(サーバ/クライアント)所有者にコーヒーを淹れる

## Construction Recipe of Services (CRS)

設定たるサーバ構築レシピ。シングルドキュメントのYAML (`*.crs.yaml`) で、トップレベルはマップのリスト。マップは次の仕様を持つ。

- (req) id: 
- (opt) root: サーバのドキュメントルート。省略時はデフォルト値。
- (opt) port: 使用するポート。省略時はデフォルト値。
- (opt) proto: 通信プロトコル。`ssh` (SSH), `http` (HTTP), `ws` (WebSocket), `dav` (WebDAV)のいずれかで、省略時はHTTP。
- (opt) preserves: パスと許可情報のマップ。許可情報は禁止されるもので、`R` (読み込み), `W` (書き込み),  `X` (実行), `D` (削除)のいずれか又は複数である(複数の場合この順で並べられる)。削除禁止は単純削除のほか移動に伴う削除も禁止対象。パスがディレクトリの場合、傘下のファイルシステムエンティティにも敷衍される(ただし別途指定されていれば上書きされる)。
- (opt) secrets: authorized-keysのファイルパス。省略時はデフォルト値。

preserves の `X` (実行禁止) は、コマンド実行を計画しているため先んじて入れておく。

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
