// RFC 9421 HTTP Message Signatures, Heimdall profile.
//
// The client sends one Authorization header:
//   Authorization: Signature keyId="<ssh SHA256 fingerprint>",
//     algorithm="ed25519",created=<unix seconds>,signature="<base64>"
// The signed signature base is:
//   "@method": PUT
//   "@path": /Code/Lastiore/lib/core.base.dart
//   "content-digest": sha-256=:<base64 SHA-256 of body>:
//   "@signature-params": ("@method" "@path" "content-digest");created=<...>;
//     keyid="<...>";alg="ed25519"

import "dart:convert";
import "dart:typed_data";

import "package:pointycastle/digests/sha256.dart";

import "ed25519.dart";
import "keys.dart";

/// Maximum accepted clock skew of a signature, in seconds.
const maxAgeSeconds = 300;

/// Builds the RFC 9421 signature base for the Heimdall profile.
String signatureBase({
  required String method,
  required String path,
  required Uint8List body,
  required int created,
  required String keyId,
}) {
  final digest = SHA256Digest().process(body);
  final contentDigest = "sha-256=:${base64Encode(digest)}:";
  return "\"@method\": $method\n"
      "\"@path\": $path\n"
      "\"content-digest\": $contentDigest\n"
      "\"@signature-params\": (\"@method\" \"@path\" \"content-digest\")"
      ";created=$created;keyid=\"$keyId\";alg=\"ed25519\"";
}

/// Builds the Authorization header value for a request.
String signRequest({
  required Uint8List seed,
  required Uint8List publicKey,
  required String method,
  required String path,
  required Uint8List body,
  int? created,
}) {
  final keyId = sshFingerprint(sshPublicKeyBlob(publicKey));
  final createdValue = created ?? DateTime.now().millisecondsSinceEpoch ~/ 1000;
  final base = signatureBase(
    method: method,
    path: path,
    body: body,
    created: createdValue,
    keyId: keyId,
  );
  final signature = ed25519Sign(seed, utf8.encode(base));
  return "Signature keyId=\"$keyId\",algorithm=\"ed25519\","
      "created=$createdValue,signature=\"${base64Encode(signature)}\"";
}

/// Parses the parameters of a Signature Authorization header.
Map<String, String> parseAuthorization(String header) {
  final params = <String, String>{};
  final rest = header.replaceFirst(RegExp(r"^Signature\s+"), "");
  for (final m in RegExp("(\\w+)=\"([^\"]*)\"|(\\w+)=(\\d+)").allMatches(rest)) {
    params[m.group(1) ?? m.group(3)!] = m.group(2) ?? m.group(4)!;
  }
  return params;
}

/// Verifies a request against the authorized keys. Any mismatch,
/// stale timestamp, or malformed header returns false (deny).
bool verifyRequest({
  required List<AuthorizedKey> keys,
  required String method,
  required String path,
  required Uint8List body,
  required String authorization,
  int? now,
}) {
  final params = parseAuthorization(authorization);
  final keyId = params["keyId"];
  final created = int.tryParse(params["created"] ?? "");
  final signatureB64 = params["signature"];
  if (keyId == null || created == null || signatureB64 == null) {
    return false;
  }
  if (params["algorithm"] != "ed25519") return false;
  final nowValue = now ?? DateTime.now().millisecondsSinceEpoch ~/ 1000;
  if ((nowValue - created).abs() > maxAgeSeconds) return false;

  final Uint8List signature;
  try {
    signature = base64Decode(signatureB64);
  } catch (_) {
    return false;
  }
  final base = signatureBase(
    method: method,
    path: path,
    body: body,
    created: created,
    keyId: keyId,
  );
  for (final key in keys.where((k) => k.fingerprint == keyId)) {
    if (ed25519Verify(key.publicKey, utf8.encode(base), signature)) {
      return true;
    }
  }
  return false;
}
