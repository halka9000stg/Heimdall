// Parsing of sshd's authorized_keys and of unencrypted OpenSSH
// Ed25519 private keys, so Heimdall shares sshd's key material.

import "dart:convert";
import "dart:io";
import "dart:typed_data";

import "package:pointycastle/digests/sha256.dart";

/// One ssh-ed25519 key from an authorized_keys file.
class AuthorizedKey {
  /// SSH-style fingerprint: `SHA256:<base64 without padding>`.
  final String fingerprint;

  /// 32 raw public-key bytes.
  final Uint8List publicKey;

  AuthorizedKey(this.fingerprint, this.publicKey);
}

/// SSH-style SHA256 fingerprint of a public-key blob.
String sshFingerprint(Uint8List blob) {
  final digest = SHA256Digest().process(blob);
  return "SHA256:${base64Encode(digest).replaceAll("=", "")}";
}

/// Encodes a raw Ed25519 public key as an SSH public-key blob.
Uint8List sshPublicKeyBlob(Uint8List publicKey) {
  final type = utf8.encode("ssh-ed25519");
  final out = BytesBuilder();
  void writeString(List<int> bytes) {
    final len = ByteData(4)..setUint32(0, bytes.length);
    out.add(len.buffer.asUint8List());
    out.add(bytes);
  }

  writeString(type);
  writeString(publicKey);
  return out.takeBytes();
}

class _Reader {
  final Uint8List _bytes;
  int _offset = 0;
  _Reader(this._bytes);

  Uint8List readString() {
    final len = ByteData.sublistView(this._bytes, this._offset).getUint32(0);
    this._offset += 4;
    final out =
        Uint8List.sublistView(this._bytes, this._offset, this._offset + len);
    this._offset += len;
    return out;
  }

  Uint8List readBytes(int count) {
    final out =
        Uint8List.sublistView(this._bytes, this._offset, this._offset + count);
    this._offset += count;
    return out;
  }
}

/// Loads the ssh-ed25519 keys from an authorized_keys file.
List<AuthorizedKey> loadAuthorizedKeys(String path) {
  final file = File(path);
  final keys = <AuthorizedKey>[];
  if (!file.existsSync()) return keys;
  for (final line in file.readAsLinesSync()) {
    final parts = line.trim().split(RegExp(r"\s+"));
    if (parts.length < 2 || parts[0] != "ssh-ed25519") continue;
    final blob = base64Decode(parts[1]);
    final reader = _Reader(blob);
    reader.readString(); // key type
    final publicKey = reader.readString();
    keys.add(AuthorizedKey(sshFingerprint(blob), publicKey));
  }
  return keys;
}

/// Ed25519 private-key material: 32-byte seed and public key.
typedef PrivateKeyMaterial = ({Uint8List seed, Uint8List publicKey});

/// Reads an unencrypted OpenSSH Ed25519 private key.
PrivateKeyMaterial loadPrivateKey(String path) {
  final text = File(path).readAsStringSync();
  final base64Body = text
      .split("\n")
      .where((l) => l.isNotEmpty && !l.startsWith("-----"))
      .join();
  final bytes = base64Decode(base64Body);
  const magic = "openssh-key-v1\x00";
  if (utf8.decode(bytes.sublist(0, magic.length)) != magic) {
    throw FormatException("not an OpenSSH private key: $path");
  }
  final reader = _Reader(Uint8List.sublistView(bytes, magic.length));
  final cipher = utf8.decode(reader.readString());
  reader.readString(); // kdf name
  reader.readString(); // kdf options
  if (cipher != "none") {
    throw FormatException(
        "encrypted private keys are not supported (cipher: $cipher)");
  }
  final keyCount = ByteData.sublistView(reader.readBytes(4)).getUint32(0);
  if (keyCount != 1) {
    throw FormatException("expected exactly one key, found $keyCount");
  }
  reader.readString(); // public key blob
  final privateSection = _Reader(reader.readString());
  privateSection.readBytes(8); // checkints
  final type = utf8.decode(privateSection.readString());
  if (type != "ssh-ed25519") {
    throw FormatException("not an Ed25519 key: $type");
  }
  final publicKey = privateSection.readString();
  final privateKey = privateSection.readString(); // seed || public key
  return (seed: privateKey.sublist(0, 32), publicKey: publicKey);
}
