## 0.1.0

- Initial release.
- `hd serve`: HTTP PUT upload server writing under a root directory,
  guarded by RFC 9421 HTTP Message Signatures in the `Authorization`
  header, verified against the ssh-ed25519 keys in sshd's
  `authorized_keys`. No matching key means 403.
- `hd put`: client signing requests with an unencrypted OpenSSH
  Ed25519 private key. The signature covers `@method`, `@path`, and
  `content-digest`; timestamps more than 300 seconds off are denied.
- Ed25519 signing and verification implemented in pure Dart
  (BigInt curve arithmetic, pointycastle SHA-512), checked against
  the RFC 8032 test vector.
