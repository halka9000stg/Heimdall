# Heimdall

Authenticated file access server and client, guarded by RFC 9421
HTTP Message Signatures verified against sshd's `authorized_keys`.
Named for Heimdall, watchman of the Bifrost, who decides who may pass.

German backronym: HTTP-Eingang mit Identitätsprüfung,
Message-Signatur, Datei-Annahme und Limitierter Leitung.

Specification: `docs/spec.md` (revision draft: `docs/spec-revision.md`).

## Usage

Server (defaults: port 8004, root `~/storage/shared`,
authorized-keys `~/.ssh/authorized_keys`):

    hd serve [<id>] [--ssh|dav|ws|http] [--port <port>]
             [--root <dir>] [--authorized-keys <file-uri>]
    hd serve --crs <file-uri>     # launch from a CRS recipe (YAML)
    hdd ...                       # alias of hd serve

Client (bind a remote once, then address it by id; the key file is
resolved command option > binding > `~/.ssh/id_ed25519`):

    hd remote add <id> <host> [--port <port>] [--key <private-key>]
    hd list|meta|rm <id> <fs-target-uri>
    hd put|add <id> [--enc <encoding>] <fs-target-uri> \
        ((<data> (--b|--h))|(--i <fs-from-uri>))
    hd get <id> <fs-target-uri> <fs-to-uri>
    hd mv <id> <fs-target-uri> <fs-to-uri>
    hd lock <id> [--share] <fs-target-uri>   # holds until stdin closes
    hd ping|stat <id>
    hd gnew|pull|push|commit|gstat|stage|unstage|mkbc|rmbc|lsbc|swbc|glog|gdiff <id> ...

Legacy form still works (the remote path is the URL path):

    hd put [--key <private-key>] <url> <local-file>

## Implementation status

Implemented:

- Protocols http / ws / dav on one listener: signed operation API
  (`POST /_hd/op`), signed WebSocket sessions (`/_hd/ws`), minimal
  WebDAV (OPTIONS, PROPFIND, GET, HEAD, PUT, DELETE, MKCOL, MOVE,
  COPY; signed requests, or HTTP Basic when the operator sets
  `HEIMDALL_DAV_USER` / `HEIMDALL_DAV_PASSWORD`), and the legacy
  signed `PUT /<path>` upload.
- Client operations list / meta / put / add / get / rm / mv,
  ping / stat, remote add / delete / show / list (bindings stored
  as YAML in `~/.config/heimdall/remotes.yaml`, overridable with
  `HEIMDALL_CONFIG`), and joke commands massage / do418 / do2324.
- Git commands run server-side with the system `git`.
- CRS recipes (`*.crs.yaml`) with preserves (R/W/X/D prohibitions,
  directory entries extend to descendants, specific entries
  override), enforced server-side.
- Locks are the filesystem's own locks, held server-side and owned
  by the WebSocket session: `hd lock` holds until stdin closes,
  `free` is the early release inside that session, and disconnect
  releases automatically. Plain HTTP has no session, so lock/free
  over HTTP alone are rejected with an explanatory error; a
  separate `hd free` process owns nothing to free.

Not implemented:

- ssh protocol (server, client, `hd ssh login/logout`): depends on
  the unfinished sshlib_srv wrapper library and throws
  `SshNotImplementedException` (CLI exit code 69).
- Command execution beyond the git commands.
- WebDAV locking (LOCK/UNLOCK) and property patching.

## Authentication profile

One `Authorization` header:

    Authorization: Signature keyId="<ssh SHA256 fingerprint>",
      algorithm="ed25519",created=<unix seconds>,signature="<base64>"

The signature covers the RFC 9421 signature base over `@method`,
`@path`, and `content-digest` (SHA-256 of the body). Timestamps
more than 300 seconds off are denied. Verification uses the
ssh-ed25519 keys in `authorized_keys`; no match means 403.

Ed25519 signing/verification is implemented in `lib/ed25519.dart`
(BigInt curve arithmetic, pointycastle SHA-512), since pointycastle
has no Ed25519 signer. Checked against the RFC 8032 test vector.
