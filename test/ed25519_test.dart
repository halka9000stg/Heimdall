import "dart:typed_data";
import "package:heimdall_srv/ed25519.dart";

Uint8List hex(String s) => Uint8List.fromList([
      for (int i = 0; i < s.length; i += 2)
        int.parse(s.substring(i, i + 2), radix: 16)
    ]);
String toHex(Uint8List b) =>
    b.map((e) => e.toRadixString(16).padLeft(2, "0")).join();

void main() {
  // RFC 8032 TEST 1
  final seed =
      hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
  final pk =
      hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
  final sig =
      hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
          "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
  assert(toHex(ed25519PublicKey(seed)) == toHex(pk), "public key");
  assert(toHex(ed25519Sign(seed, [])) == toHex(sig), "sign");
  assert(ed25519Verify(pk, [], sig), "verify");
  assert(!ed25519Verify(pk, [1], sig), "verify rejects wrong message");
  print("all ed25519 checks passed");
}
