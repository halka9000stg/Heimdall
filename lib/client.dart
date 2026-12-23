import "dart:convert";
import "dart:io";
import "dart:typed_data";

import "keys.dart";
import "remotes.dart";
import "signature.dart";
import "ssh_stub.dart";

String get _home => Platform.environment["HOME"] ?? ".";

/// Client for one bound this.remote. Key file resolution order:
/// command option > this.remote binding > default `~/.ssh/id_ed25519`.
class HeimdallClient {
  /// The bound remote this client talks to.
  final Remote remote;

  /// Resolved private-key path (command > binding > default).
  final String keyPath;

  /// Creates a client for [remote].
  HeimdallClient(this.remote, {String? keyOption})
      : keyPath = keyOption ?? remote.keyPath ?? "$_home/.ssh/id_ed25519";

  Uri get _base {
    String host = this.remote.host;
    String scheme = "http";
    if (host.contains("://")) {
      final parsed = Uri.parse(host);
      scheme = parsed.scheme;
      host = parsed.host;
    }
    return Uri(scheme: scheme, host: host, port: this.remote.port);
  }

  void _requireNotSsh(String what) {
    if (this.remote.proto == "ssh") {
      throwSshNotImplemented(what);
    }
  }

  /// Sends one signed operation to `POST /_hd/op`.
  Future<Map<String, Object?>> op(Map<String, Object?> request) async {
    this._requireNotSsh(
        "client operation ${request["op"]} to ${this.remote.id.value}");
    final body = Uint8List.fromList(utf8.encode(jsonEncode(request)));
    final key = loadPrivateKey(this.keyPath);
    final authorization = signRequest(
      seed: key.seed,
      publicKey: key.publicKey,
      method: "POST",
      path: "/_hd/op",
      body: body,
    );
    final client = HttpClient();
    client.findProxy = HttpClient.findProxyFromEnvironment;
    try {
      final req = await client.postUrl(this._base.replace(path: "/_hd/op"));
      req.headers.set("authorization", authorization);
      req.headers.contentType = ContentType.json;
      req.add(body);
      final response = await req.close();
      final text = await response.transform(utf8.decoder).join();
      if (response.statusCode != 200) {
        throw HttpException("${response.statusCode} $text");
      }
      return jsonDecode(text) as Map<String, Object?>;
    } finally {
      client.close();
    }
  }

  /// Opens a signed WebSocket session. Locks taken on it are owned
  /// by the session and released when it closes.
  Future<WebSocket> connectSession() async {
    this._requireNotSsh("WebSocket session to ${this.remote.id.value}");
    final key = loadPrivateKey(this.keyPath);
    final authorization = signRequest(
      seed: key.seed,
      publicKey: key.publicKey,
      method: "GET",
      path: "/_hd/ws",
      body: Uint8List(0),
    );
    final uri = this._base.replace(
        scheme: this._base.scheme == "https" ? "wss" : "ws", path: "/_hd/ws");
    return WebSocket.connect(uri.toString(),
        headers: <String, String>{"authorization": authorization});
  }
}

/// Legacy client: `hd put [--key <private-key>] <url> <local-file>`.
Future<int> legacyPut(List<String> positional, String? keyOption) async {
  final url = Uri.parse(positional[0]);
  final body = await File(positional[1]).readAsBytes();
  final key = loadPrivateKey(keyOption ?? "$_home/.ssh/id_ed25519");
  final authorization = signRequest(
    seed: key.seed,
    publicKey: key.publicKey,
    method: "PUT",
    path: url.path,
    body: body,
  );
  final client = HttpClient();
  client.findProxy = HttpClient.findProxyFromEnvironment;
  try {
    final req = await client.putUrl(url);
    req.headers.set("authorization", authorization);
    req.add(body);
    final response = await req.close();
    final text = await response.transform(utf8.decoder).join();
    stdout.writeln("${response.statusCode} $text");
    return response.statusCode == 200 ? 0 : 1;
  } finally {
    client.close();
  }
}
