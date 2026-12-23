import "dart:async";
import "dart:convert";
import "dart:io";
import "dart:typed_data";

import "ids.dart";
import "keys.dart";
import "preserves.dart";
import "signature.dart";
import "ssh_stub.dart";

/// Server configuration for one Heimdall service.
/// Configuration of one Heimdall service.
class ServerConfig {
  /// Service identifier.
  final HeimdallId id;

  /// Protocol: http, ws, dav, or ssh.
  final String proto;

  /// Document root directory.
  final String root;

  /// Listening port.
  final int port;

  /// authorized_keys file path.
  final String authorizedKeysPath;

  /// Path prohibitions enforced by the server.
  final Preserves preserves;

  /// Creates a server configuration.
  const ServerConfig({
    required this.id,
    this.proto = "http",
    required this.root,
    this.port = 8004,
    required this.authorizedKeysPath,
    this.preserves = Preserves.none,
  });
}

/// An operation failure carrying an HTTP status code.
class OpException implements Exception {
  /// HTTP status code for the failure.
  final int status;

  /// Human-readable failure message.
  final String message;

  /// Creates an operation failure.
  const OpException(this.status, this.message);
  @override
  String toString() => message;
}

/// A running Heimdall server.
///
/// http, ws, and dav are all served over one HTTP listener: the
/// operation API (`POST /_hd/op`, RFC 9421 signed), the WebSocket
/// session endpoint (`/_hd/ws`, signed upgrade) that holds file
/// locks, and -- for proto dav -- WebDAV methods. The legacy signed
/// `PUT /<path>` upload keeps working on every protocol.
///
/// ssh depends on the unfinished sshlib_srv wrapper and throws
/// [SshNotImplementedException].
class HeimdallServer {
  /// This server's configuration.
  final ServerConfig config;

  /// Authorized keys loaded from the configured file.
  final List<AuthorizedKey> keys;

  /// When this server object was created.
  final DateTime startedAt = DateTime.now();
  HttpServer? _httpServer;

  /// Creates a server; call [start] to listen.
  HeimdallServer(this.config)
      : keys = loadAuthorizedKeys(config.authorizedKeysPath);

  /// The actually bound port (useful with port 0).
  int get boundPort => this._httpServer?.port ?? this.config.port;

  /// Starts listening. Throws [SshNotImplementedException] for ssh.
  Future<void> start() async {
    if (this.config.proto == "ssh") {
      throwSshNotImplemented("hd serve --ssh (server ${this.config.id.value})");
    }
    await Directory(this.config.root).create(recursive: true);
    final server = await HttpServer.bind(InternetAddress.anyIPv4, config.port);
    this._httpServer = server;
    stderr.writeln(
        "heimdall: id ${this.config.id.value}, proto ${this.config.proto}, "
        "${this.keys.length} authorized key(s), root ${this.config.root}, "
        "port ${server.port}");
    server.listen(this._handle);
  }

  /// Stops listening.
  Future<void> close() async {
    await this._httpServer?.close(force: true);
  }

  // ---- path handling ----

  /// Resolves a client target (file URI or plain path) to a
  /// root-relative path. Absolute paths are taken as root-relative;
  /// `..` escaping the root is rejected.
  String relativeTarget(String target) {
    String path = target;
    if (path.startsWith("file://")) {
      path = Uri.parse(path).path;
    } else {
      path = Uri.decodeComponent(path);
    }
    final parts = <String>[];
    for (final part in path.split("/")) {
      if (part.isEmpty || part == ".") continue;
      if (part == "..") {
        if (parts.isEmpty) {
          throw const OpException(400, "target escapes the server root");
        }
        parts.removeLast();
      } else {
        parts.add(part);
      }
    }
    return parts.join("/");
  }

  String absolute(String relative) =>
      relative.isEmpty ? this.config.root : "${this.config.root}/$relative";

  void requireAllowed(String relative, String operation) {
    if (this.config.preserves.isProhibited(relative, operation)) {
      throw OpException(403, "preserves: $operation prohibited on /$relative");
    }
  }

  // ---- HTTP handling ----

  Future<void> _handle(HttpRequest req) async {
    try {
      if (req.uri.path == "/_hd/ws" &&
          WebSocketTransformer.isUpgradeRequest(req)) {
        await this._handleWebSocket(req);
        return;
      }
      final body = await _readBody(req);
      if (!this._authorized(req, body)) {
        await this._respond(req, HttpStatus.forbidden, "denied");
        stderr.writeln("denied: ${req.method} ${req.uri.path}");
        return;
      }
      if (req.uri.path == "/_hd/op" && req.method == "POST") {
        final request = jsonDecode(utf8.decode(body)) as Map<String, Object?>;
        final result = await this.dispatch(request);
        await this._respondJson(req, HttpStatus.ok, result);
        return;
      }
      if (this.config.proto == "dav" && await this._handleDav(req, body)) {
        return;
      }
      if (req.method == "PUT") {
        final String relative = this.relativeTarget(req.uri.path);
        this.requireAllowed(relative, "W");
        final File file = File(this.absolute(relative));
        if (await FileSystemEntity.isDirectory(file.path)) {
          throw const OpException(409, "target is a directory");
        }
        await file.parent.create(recursive: true);
        await file.writeAsBytes(body);
        await this._respond(req, HttpStatus.ok, "ok");
        stderr.writeln("accepted: PUT ${req.uri.path} (${body.length} B)");
        return;
      }
      await this
          ._respond(req, HttpStatus.methodNotAllowed, "method not allowed");
    } on OpException catch (e) {
      await this._respond(req, e.status, e.message);
    } catch (e) {
      await this._respond(req, HttpStatus.internalServerError, "$e");
    }
  }

  Future<Uint8List> _readBody(HttpRequest req) async {
    final builder = BytesBuilder();
    await for (final chunk in req) {
      builder.add(chunk);
    }
    return builder.takeBytes();
  }

  bool _authorized(HttpRequest req, Uint8List body) {
    final authorization = req.headers.value("authorization") ?? "";
    if (verifyRequest(
      keys: this.keys,
      method: req.method,
      path: req.uri.path,
      body: body,
      authorization: authorization,
    )) {
      return true;
    }
    // WebDAV's general method: HTTP Basic, when the operator sets
    // HEIMDALL_DAV_USER / HEIMDALL_DAV_PASSWORD.
    if (this.config.proto == "dav") {
      final user = Platform.environment["HEIMDALL_DAV_USER"];
      final password = Platform.environment["HEIMDALL_DAV_PASSWORD"];
      if (user != null &&
          password != null &&
          authorization.startsWith("Basic ")) {
        final decoded =
            utf8.decode(base64Decode(authorization.substring("Basic ".length)));
        return decoded == "$user:$password";
      }
    }
    return false;
  }

  Future<void> _respond(HttpRequest req, int status, String text) async {
    req.response.statusCode = status;
    req.response.write(text);
    await req.response.close();
  }

  Future<void> _respondJson(
      HttpRequest req, int status, Map<String, Object?> json) async {
    req.response.statusCode = status;
    req.response.headers.contentType = ContentType.json;
    req.response.write(jsonEncode(json));
    await req.response.close();
  }

  // ---- WebSocket sessions and locks ----

  Future<void> _handleWebSocket(HttpRequest req) async {
    final authorized = verifyRequest(
      keys: this.keys,
      method: req.method,
      path: req.uri.path,
      body: Uint8List(0),
      authorization: req.headers.value("authorization") ?? "",
    );
    if (!authorized) {
      await this._respond(req, HttpStatus.forbidden, "denied");
      return;
    }
    final socket = await WebSocketTransformer.upgrade(req);
    // Locks owned by this session: relative path -> open file.
    // Released on free, and automatically when the session ends
    // (Rust-like ownership: the session owns its locks).
    final held = <String, RandomAccessFile>{};
    Future<void> releaseAll() async {
      for (final raf in held.values) {
        try {
          await raf.unlock();
        } catch (_) {}
        await raf.close();
      }
      held.clear();
    }

    socket.listen((Object? message) async {
      try {
        final request = jsonDecode(message as String) as Map<String, Object?>;
        final op = request["op"] as String? ?? "";
        if (op == "lock") {
          final relative = this.relativeTarget(request["target"] as String);
          this.requireAllowed(relative, "R");
          final share = request["share"] as bool? ?? false;
          if (held.containsKey(relative)) {
            throw const OpException(409, "already locked by this session");
          }
          final File file = File(this.absolute(relative));
          if (!await file.exists()) {
            throw const OpException(404, "no such file");
          }
          final raf = await file.open(mode: FileMode.append);
          await raf
              .lock(share ? FileLock.shared : FileLock.exclusive)
              .timeout(const Duration(seconds: 5), onTimeout: () {
            throw const OpException(423, "lock busy");
          });
          held[relative] = raf;
          socket.add(jsonEncode(<String, Object?>{
            "ok": true,
            "locked": relative,
            "share": share,
          }));
        } else if (op == "free") {
          final relative = this.relativeTarget(request["target"] as String);
          final raf = held.remove(relative);
          if (raf == null) {
            throw const OpException(409, "not locked by this session");
          }
          await raf.unlock();
          await raf.close();
          socket.add(jsonEncode(<String, Object?>{
            "ok": true,
            "freed": relative,
          }));
        } else {
          final result = await this.dispatch(request);
          socket.add(jsonEncode(result));
        }
      } on OpException catch (e) {
        socket.add(jsonEncode(<String, Object?>{
          "ok": false,
          "status": e.status,
          "error": e.message,
        }));
      } catch (e) {
        socket.add(jsonEncode(<String, Object?>{
          "ok": false,
          "status": 500,
          "error": "$e",
        }));
      }
    }, onDone: releaseAll, onError: (_) => releaseAll());
  }

  // ---- operation this.dispatch ----

  /// Dispatches one decoded operation request.
  Future<Map<String, Object?>> dispatch(Map<String, Object?> request) async {
    final op = request["op"] as String? ?? "";
    switch (op) {
      case "ping":
        return <String, Object?>{"ok": true, "pong": this.config.id.value};
      case "stat":
        return <String, Object?>{
          "ok": true,
          "id": this.config.id.value,
          "proto": this.config.proto,
          "root": this.config.root,
          "port": this.boundPort,
          "authorizedKeys": this.keys.length,
          "startedAt": this.startedAt.toIso8601String(),
          "uptimeSeconds": DateTime.now().difference(this.startedAt).inSeconds,
        };
      case "list":
        return this._opList(request);
      case "meta":
        return this._opMeta(request);
      case "put":
        return this._opPut(request, append: false);
      case "add":
        return this._opPut(request, append: true);
      case "get":
        return this._opGet(request);
      case "rm":
        return this._opRm(request);
      case "mv":
        return this._opMv(request);
      case "lock":
      case "free":
        throw const OpException(
            400,
            "lock/free need a WebSocket session (ownership is tied to "
            "the connection); plain HTTP has no session to own the lock");
      case "git":
        return this._opGit(request);
      default:
        throw OpException(400, "unknown op: $op");
    }
  }

  String _target(Map<String, Object?> request) =>
      this.relativeTarget(request["target"] as String? ?? "");

  Future<Map<String, Object?>> _opList(Map<String, Object?> request) async {
    final relative = _target(request);
    this.requireAllowed(relative, "R");
    final path = this.absolute(relative);
    final type = await FileSystemEntity.type(path, followLinks: false);
    if (type == FileSystemEntityType.notFound) {
      throw const OpException(404, "no such target");
    }
    if (type == FileSystemEntityType.link) {
      return <String, Object?>{
        "ok": true,
        "type": "link",
        "target": await Link(path).target(),
      };
    }
    if (type == FileSystemEntityType.file) {
      final stat = await File(path).stat();
      return <String, Object?>{
        "ok": true,
        "type": "file",
        "size": stat.size,
        "modified": stat.modified.toIso8601String(),
      };
    }
    final entries = <Map<String, Object?>>[];
    await for (final entity in Directory(path).list(followLinks: false)) {
      final name = entity.path.split("/").last;
      final entityType =
          await FileSystemEntity.type(entity.path, followLinks: false);
      entries.add(<String, Object?>{
        "name": name,
        "type": entityType.toString().split(".").last,
      });
    }
    entries
        .sort((a, b) => (a["name"] as String).compareTo(b["name"] as String));
    return <String, Object?>{
      "ok": true,
      "type": "directory",
      "entries": entries
    };
  }

  Future<Map<String, Object?>> _opMeta(Map<String, Object?> request) async {
    final relative = _target(request);
    this.requireAllowed(relative, "R");
    final path = this.absolute(relative);
    final type = await FileSystemEntity.type(path, followLinks: false);
    if (type == FileSystemEntityType.notFound) {
      throw const OpException(404, "no such target");
    }
    int size = 0;
    if (type == FileSystemEntityType.directory) {
      await for (final entity
          in Directory(path).list(recursive: true, followLinks: false)) {
        if (entity is File) size += await entity.length();
      }
    } else if (type == FileSystemEntityType.link) {
      final targetPath = await Link(path).target();
      final resolved = targetPath.startsWith("/")
          ? targetPath
          : "${File(path).parent.path}/$targetPath";
      size = await File(resolved).length();
    } else {
      size = await File(path).length();
    }
    final stat = await FileStat.stat(path);
    return <String, Object?>{
      "ok": true,
      "type": type.toString().split(".").last,
      "size": size,
      "modified": stat.modified.toIso8601String(),
      "accessed": stat.accessed.toIso8601String(),
      "mode": stat.modeString(),
    };
  }

  Future<Map<String, Object?>> _opPut(Map<String, Object?> request,
      {required bool append}) async {
    final relative = _target(request);
    this.requireAllowed(relative, "W");
    final path = this.absolute(relative);
    if (await FileSystemEntity.isDirectory(path)) {
      throw const OpException(409, "target is a directory");
    }
    final data = base64Decode(request["data"] as String? ?? "");
    final file = File(path);
    await file.parent.create(recursive: true);
    await file.writeAsBytes(data,
        mode: append ? FileMode.append : FileMode.write);
    return <String, Object?>{
      "ok": true,
      "written": data.length,
      "enc": request["enc"],
    };
  }

  Future<Map<String, Object?>> _opGet(Map<String, Object?> request) async {
    final relative = _target(request);
    this.requireAllowed(relative, "R");
    final File file = File(this.absolute(relative));
    if (!await file.exists()) {
      throw const OpException(404, "no such file");
    }
    final data = await file.readAsBytes();
    return <String, Object?>{
      "ok": true,
      "data": base64Encode(data),
      "size": data.length,
      "enc": request["enc"],
    };
  }

  Future<Map<String, Object?>> _opRm(Map<String, Object?> request) async {
    final relative = _target(request);
    if (relative.isEmpty) {
      throw const OpException(400, "refusing to remove the root");
    }
    this.requireAllowed(relative, "D");
    final path = this.absolute(relative);
    final type = await FileSystemEntity.type(path, followLinks: false);
    if (type == FileSystemEntityType.notFound) {
      throw const OpException(404, "no such target");
    }
    if (type == FileSystemEntityType.directory) {
      await Directory(path).delete(recursive: true);
    } else if (type == FileSystemEntityType.link) {
      await Link(path).delete();
    } else {
      await File(path).delete();
    }
    return <String, Object?>{"ok": true, "removed": relative};
  }

  Future<Map<String, Object?>> _opMv(Map<String, Object?> request) async {
    final relative = _target(request);
    final toRelative = this.relativeTarget(request["to"] as String? ?? "");
    this.requireAllowed(relative, "D");
    this.requireAllowed(toRelative, "W");
    final from = this.absolute(relative);
    final to = this.absolute(toRelative);
    final type = await FileSystemEntity.type(from, followLinks: false);
    if (type == FileSystemEntityType.notFound) {
      throw const OpException(404, "no such target");
    }
    await File(to).parent.create(recursive: true);
    if (type == FileSystemEntityType.directory) {
      await Directory(from).rename(to);
    } else {
      await File(from).rename(to);
    }
    return <String, Object?>{"ok": true, "moved": relative, "to": toRelative};
  }

  // ---- git ----

  Future<Map<String, Object?>> _opGit(Map<String, Object?> request) async {
    final relative = _target(request);
    this.requireAllowed(relative, "X");
    final dir = this.absolute(relative);
    final sub = request["sub"] as String? ?? "";
    final arg = request["arg"] as String?;
    final arg2 = request["arg2"] as String?;
    final List<String> args;
    String workDir = dir;
    switch (sub) {
      case "gnew":
        if (arg == null) {
          args = <String>["init", dir];
          workDir = this.config.root;
        } else {
          args = <String>["clone", arg, dir];
          workDir = this.config.root;
        }
      case "pull":
        args = request["force"] == true
            ? <String>["fetch", "--all"]
            : <String>["pull"];
      case "push":
        args = <String>["push"];
      case "commit":
        args = <String>["commit", "-m", arg ?? ""];
      case "gstat":
        args = <String>["status", "--short", "--branch"];
      case "stage":
        args = <String>["add", "--", arg ?? "."];
      case "unstage":
        args = <String>["restore", "--staged", "--", arg ?? "."];
      case "mkbc":
        args = <String>["branch", arg ?? ""];
      case "rmbc":
        args = <String>["branch", "-d", arg ?? ""];
      case "lsbc":
        args = <String>["branch", "--list"];
      case "swbc":
        // Uncommitted changes are remembered (stashed) before switching.
        final status = await Process.run(
            "git", <String>["status", "--porcelain"],
            workingDirectory: dir);
        if ((status.stdout as String).trim().isNotEmpty) {
          final stash = await Process.run(
              "git",
              <String>[
                "stash",
                "push",
                "--include-untracked",
                "-m",
                "heimdall swbc"
              ],
              workingDirectory: dir);
          if (stash.exitCode != 0) {
            throw OpException(500, "git stash failed: ${stash.stderr}");
          }
        }
        args = <String>["switch", arg ?? ""];
      case "glog":
        final limit = (request["limit"] as num?)?.toInt() ?? 20;
        args = <String>["log", "--oneline", "-n", "$limit"];
      case "gdiff":
        args = <String>["diff", arg ?? "", arg2 ?? ""];
      default:
        throw OpException(400, "unknown git subcommand: $sub");
    }
    if (sub != "gnew") {
      await Directory(dir).create(recursive: true);
    }
    final result = await Process.run("git", args, workingDirectory: workDir);
    final output = "${result.stdout}${result.stderr}".trim();
    if (result.exitCode != 0) {
      throw OpException(500, "git ${args.join(" ")} failed: $output");
    }
    if (sub == "pull" && request["force"] == true) {
      final reset = await Process.run(
          "git", <String>["reset", "--hard", "FETCH_HEAD"],
          workingDirectory: dir);
      if (reset.exitCode != 0) {
        throw OpException(500, "git reset failed: ${reset.stderr}");
      }
    }
    if (sub == "gnew" && arg2 != null) {
      // --push <git-remote-push-uri>: separate push URL.
      final setPush = await Process.run(
          "git", <String>["remote", "set-url", "--push", "origin", arg2],
          workingDirectory: dir);
      if (setPush.exitCode != 0) {
        throw OpException(500, "git remote set-url failed: ${setPush.stderr}");
      }
    }
    return <String, Object?>{"ok": true, "output": output};
  }

  // ---- WebDAV ----

  /// Minimal WebDAV: OPTIONS, PROPFIND, GET, HEAD, PUT, DELETE,
  /// MKCOL, MOVE, COPY. Returns false when the method is not DAV.
  Future<bool> _handleDav(HttpRequest req, Uint8List body) async {
    const davMethods = <String>{
      "OPTIONS",
      "PROPFIND",
      "GET",
      "HEAD",
      "DELETE",
      "MKCOL",
      "MOVE",
      "COPY",
    };
    if (!davMethods.contains(req.method)) return false;
    final String relative = this.relativeTarget(req.uri.path);
    final path = this.absolute(relative);
    switch (req.method) {
      case "OPTIONS":
        req.response.headers.set("DAV", "1");
        req.response.headers.set("Allow",
            "OPTIONS, PROPFIND, GET, HEAD, PUT, DELETE, MKCOL, MOVE, COPY");
        await this._respond(req, HttpStatus.ok, "");
      case "PROPFIND":
        this.requireAllowed(relative, "R");
        final type = await FileSystemEntity.type(path, followLinks: false);
        if (type == FileSystemEntityType.notFound) {
          throw const OpException(404, "no such target");
        }
        final buffer = StringBuffer()
          ..writeln("<?xml version=\"1.0\" encoding=\"utf-8\"?>")
          ..writeln("<D:multistatus xmlns:D=\"DAV:\">");
        void addResponse(String href, bool isDir, int size) {
          buffer
            ..writeln("<D:response><D:href>${this._xmlEscape(href)}</D:href>")
            ..writeln("<D:propstat><D:prop>")
            ..writeln(isDir
                ? "<D:resourcetype><D:collection/></D:resourcetype>"
                : "<D:resourcetype/>")
            ..writeln("<D:getcontentlength>$size</D:getcontentlength>")
            ..writeln("</D:prop><D:status>HTTP/1.1 200 OK</D:status>"
                "</D:propstat></D:response>");
        }

        final isDir = type == FileSystemEntityType.directory;
        addResponse(req.uri.path, isDir, isDir ? 0 : await File(path).length());
        if (isDir && req.headers.value("depth") != "0") {
          await for (final entity in Directory(path).list(followLinks: false)) {
            final name = entity.path.split("/").last;
            final entityType =
                await FileSystemEntity.type(entity.path, followLinks: false);
            final entityIsDir = entityType == FileSystemEntityType.directory;
            addResponse(
                "${req.uri.path.replaceAll(RegExp(r"/$"), "")}/$name",
                entityIsDir,
                entityIsDir ? 0 : await File(entity.path).length());
          }
        }
        buffer.writeln("</D:multistatus>");
        req.response.statusCode = 207;
        req.response.headers.contentType =
            ContentType("application", "xml", charset: "utf-8");
        req.response.write(buffer.toString());
        await req.response.close();
      case "GET":
      case "HEAD":
        this.requireAllowed(relative, "R");
        final file = File(path);
        if (!await file.exists()) {
          throw const OpException(404, "no such file");
        }
        final data = await file.readAsBytes();
        req.response.statusCode = HttpStatus.ok;
        req.response.headers.contentLength = data.length;
        if (req.method == "GET") req.response.add(data);
        await req.response.close();
      case "DELETE":
        this.requireAllowed(relative, "D");
        final type = await FileSystemEntity.type(path, followLinks: false);
        if (type == FileSystemEntityType.notFound) {
          throw const OpException(404, "no such target");
        }
        if (type == FileSystemEntityType.directory) {
          await Directory(path).delete(recursive: true);
        } else {
          await File(path).delete();
        }
        await this._respond(req, HttpStatus.noContent, "");
      case "MKCOL":
        this.requireAllowed(relative, "W");
        await Directory(path).create(recursive: true);
        await this._respond(req, HttpStatus.created, "");
      case "MOVE":
      case "COPY":
        final destination = req.headers.value("destination");
        if (destination == null) {
          throw const OpException(400, "missing Destination header");
        }
        final toRelative = this.relativeTarget(Uri.parse(destination).path);
        if (req.method == "MOVE") this.requireAllowed(relative, "D");
        this.requireAllowed(toRelative, "W");
        await File(this.absolute(toRelative)).parent.create(recursive: true);
        if (req.method == "MOVE") {
          await File(path).rename(this.absolute(toRelative));
        } else {
          await File(path).copy(this.absolute(toRelative));
        }
        await this._respond(req, HttpStatus.created, "");
    }
    return true;
  }

  String _xmlEscape(String text) => text
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;");
}
