// Ed25519 signing and verification (RFC 8032), implemented with BigInt
// curve arithmetic and pointycastle's SHA-512. pointycastle itself has
// no Ed25519 signer, hence this file.

import "dart:typed_data";

import "package:pointycastle/digests/sha512.dart";

final BigInt _p = (BigInt.one << 255) - BigInt.from(19);
final BigInt _l = (BigInt.one << 252) +
    BigInt.parse("27742317777372353535851937790883648493");
final BigInt _d = BigInt.parse(
    "37095705934669439343138083508754565189542113879843219016388785533085940283555");
final BigInt _i = BigInt.parse(
    "19681161376707505956807079304988542015446066515923890162744021073123829784752");
// Base point.
final BigInt _bx = BigInt.parse(
    "15112221349535400772501151409588531511454012693041857206046113283949847762202");
final BigInt _by = BigInt.parse(
    "46316835694926478169428394003475163141307993866256225615783033603165251855960");

class _Point {
  final BigInt x;
  final BigInt y;
  const _Point(this.x, this.y);
}

BigInt _mod(BigInt a) => a % _p;

BigInt _inv(BigInt a) => a.modPow(_p - BigInt.two, _p);

_Point _add(_Point p1, _Point p2) {
  final t = _mod(_d * p1.x * p2.x * p1.y * p2.y);
  final x = _mod((p1.x * p2.y + p2.x * p1.y) * _inv(BigInt.one + t));
  final y = _mod((p1.y * p2.y + p1.x * p2.x) * _inv(BigInt.one - t));
  return _Point(x, y);
}

_Point _scalarmult(_Point point, BigInt e) {
  _Point result = _Point(BigInt.zero, BigInt.one);
  _Point addend = point;
  BigInt k = e;
  while (k > BigInt.zero) {
    if (k.isOdd) result = _add(result, addend);
    addend = _add(addend, addend);
    k >>= 1;
  }
  return result;
}

BigInt _decodeInt(Uint8List bytes) {
  BigInt result = BigInt.zero;
  for (int i = bytes.length - 1; i >= 0; i--) {
    result = (result << 8) | BigInt.from(bytes[i]);
  }
  return result;
}

Uint8List _encodeInt(BigInt value, int length) {
  final out = Uint8List(length);
  BigInt v = value;
  for (int i = 0; i < length; i++) {
    out[i] = (v & BigInt.from(0xff)).toInt();
    v >>= 8;
  }
  return out;
}

_Point _decodePoint(Uint8List bytes) {
  final y = _decodeInt(bytes) & ((BigInt.one << 255) - BigInt.one);
  final sign = (bytes[31] >> 7) & 1;
  // x^2 = (y^2 - 1) / (d y^2 + 1)
  final yy = _mod(y * y);
  final xx = _mod((yy - BigInt.one) * _inv(_mod(_d * yy + BigInt.one)));
  BigInt x = xx.modPow((_p + BigInt.from(3)) >> 3, _p);
  if (_mod(x * x - xx) != BigInt.zero) {
    x = _mod(x * _i);
  }
  if (_mod(x * x - xx) != BigInt.zero) {
    throw ArgumentError("point is not on the curve");
  }
  if (x.isOdd != (sign == 1)) {
    x = _p - x;
  }
  return _Point(x, y);
}

Uint8List _encodePoint(_Point point) {
  final out = _encodeInt(point.y, 32);
  if (point.x.isOdd) out[31] |= 0x80;
  return out;
}

Uint8List _sha512(List<int> data) =>
    SHA512Digest().process(Uint8List.fromList(data));

/// Derives the 32-byte public key from a 32-byte Ed25519 seed.
/// Derives the Ed25519 public key from a 32-byte seed.
Uint8List ed25519PublicKey(Uint8List seed) {
  final h = _sha512(seed);
  final a = _clamp(h.sublist(0, 32));
  return _encodePoint(_scalarmult(_Point(_bx, _by), a));
}

BigInt _clamp(Uint8List h) {
  final bytes = Uint8List.fromList(h);
  bytes[0] &= 248;
  bytes[31] &= 63;
  bytes[31] |= 64;
  return _decodeInt(bytes);
}

/// Signs [message] with the 32-byte Ed25519 [seed]; returns 64 bytes.
/// Signs [message] with the Ed25519 seed; returns 64 bytes.
Uint8List ed25519Sign(Uint8List seed, List<int> message) {
  final h = _sha512(seed);
  final a = _clamp(h.sublist(0, 32));
  final publicKey = _encodePoint(_scalarmult(_Point(_bx, _by), a));
  final r = _decodeInt(_sha512([...h.sublist(32), ...message])) % _l;
  final rPoint = _scalarmult(_Point(_bx, _by), r);
  final rEncoded = _encodePoint(rPoint);
  final k = _decodeInt(_sha512([...rEncoded, ...publicKey, ...message])) % _l;
  final s = (r + k * a) % _l;
  return Uint8List.fromList([...rEncoded, ..._encodeInt(s, 32)]);
}

/// Verifies a 64-byte [signature] over [message] under [publicKey].
/// Verifies an Ed25519 signature.
bool ed25519Verify(
  Uint8List publicKey,
  List<int> message,
  Uint8List signature,
) {
  if (publicKey.length != 32 || signature.length != 64) return false;
  try {
    final aPoint = _decodePoint(publicKey);
    final rEncoded = signature.sublist(0, 32);
    final rPoint = _decodePoint(rEncoded);
    final s = _decodeInt(signature.sublist(32));
    if (s >= _l) return false;
    final k = _decodeInt(_sha512([...rEncoded, ...publicKey, ...message])) % _l;
    final left = _scalarmult(_Point(_bx, _by), s);
    final right = _add(rPoint, _scalarmult(aPoint, k));
    return left.x == right.x && left.y == right.y;
  } catch (_) {
    return false;
  }
}
