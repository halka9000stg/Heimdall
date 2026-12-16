# Heimdall

HTTP file upload guarded by RFC 9421 HTTP Message Signatures,
verified against sshd's `authorized_keys`. Named for Heimdall,
watchman of the Bifrost, who decides who may pass.

German backronym: HTTP-Eingang mit Identitätsprüfung,
Message-Signatur, Datei-Annahme und Limitierter Leitung.

## Usage

Server (writes under `--root`, default `~/storage/shared`):

    hd serve [--port 8004] [--root <dir>]
             [--authorized-keys <file>]   # default ~/.ssh/authorized_keys

Client (signs with an unencrypted OpenSSH Ed25519 private key):

    hd put [--key <private-key>] <url> <local-file>
    # default key: ~/.ssh/id_ed25519

The remote path is the URL path. Example:

    hd put http://100.85.75.36:8004/Code/Lastiore/lib/core.base.dart \
        lib/core.base.dart

## Authentication profile

One `Authorization` header:

    Authorization: Signature keyId="<ssh SHA256 fingerprint>",
      algorithm="ed25519",created=<unix seconds>,signature="<base64>"

The signature covers the RFC 9421 signature base over `@method`,
`@path`, and `content-digest` (SHA-256 of the body). Timestamps
more than 300 seconds off are denied. Verification uses the
ssh-ed25519 keys in `authorized_keys`; no match means 403.

Ed25519 signing/verification is implemented in `lib/src/ed25519.dart`
(BigInt curve arithmetic, pointycastle SHA-512), since pointycastle
has no Ed25519 signer. Checked against the RFC 8032 test vector.
