// Heimdall: authenticated file access server and client.
//
//   hd serve [<id>] [--ssh|dav|ws|http] [--port <port>]
//            [--root <dir>] [--authorized-keys <file-uri>]
//   hd serve --crs <file-uri>
//   hd <list|meta|lock|free|put|add|get|rm|mv> <id> ...
//   hd <gnew|pull|push|commit|gstat|stage|unstage|mkbc|rmbc|lsbc|
//       swbc|glog|gdiff> <id> ...
//   hd remote <add|delete|show|list> ...
//   hd <ping|stat> <id>
//   hd put [--key <private-key>] <url> <local-file>   (legacy)
//
// ssh depends on the unfinished sshlib_srv wrapper and throws
// SshNotImplementedException.

import "dart:async";
import "dart:convert";
import "dart:io";

import "package:heimdall_srv/client.dart";
import "package:heimdall_srv/ids.dart";
import "package:heimdall_srv/crs.dart";
import "package:heimdall_srv/remotes.dart";
import "package:heimdall_srv/server.dart";
import "package:heimdall_srv/ssh_stub.dart";

String get _home => Platform.environment["HOME"] ?? ".";

const _valueFlags = <String>{
  "key",
  "enc",
  "port",
  "root",
  "authorized-keys",
  "crs",
  "i",
  "lim",
  "push",
  "proto",
};
const _boolFlags = <String>{
  "ssh",
  "dav",
  "ws",
  "http",
  "share",
  "force",
  "b",
  "h",
};

class Args {
  final Map<String, String> options;
  final Set<String> flags;
  final List<String> positional;
  const Args(this.options, this.flags, this.positional);
}

Args _parse(List<String> args) {
  final options = <String, String>{};
  final flags = <String>{};
  final positional = <String>[];
  for (int i = 0; i < args.length; i++) {
    final arg = args[i];
    if (arg.startsWith("--")) {
      final name = arg.substring(2);
      if (_valueFlags.contains(name)) {
        if (i + 1 >= args.length) {
          throw FormatException("option --$name needs a value");
        }
        options[name] = args[++i];
      } else if (_boolFlags.contains(name)) {
        flags.add(name);
      } else {
        throw FormatException("unknown option: --$name");
      }
    } else if (arg == "-b" || arg == "-h") {
      flags.add(arg.substring(1));
    } else {
      positional.add(arg);
    }
  }
  return Args(options, flags, positional);
}

String _uriToPath(String value) =>
    value.startsWith("file://") ? Uri.parse(value).toFilePath() : value;

Future<void> _serve(Args args) async {
  final crsPath = args.options["crs"];
  if (crsPath != null) {
    final entries = loadCrs(_uriToPath(crsPath));
    for (final entry in entries) {
      final server = HeimdallServer(ServerConfig(
        id: entry.id,
        proto: entry.proto,
        root: entry.root ?? "$_home/storage/shared",
        port: entry.port ?? 8004,
        authorizedKeysPath:
            _uriToPath(entry.secrets ?? "$_home/.ssh/authorized_keys"),
        preserves: entry.preserves,
      ));
      await server.start();
    }
    return;
  }
  final protos = args.flags
      .where((f) => const <String>{"ssh", "dav", "ws", "http"}.contains(f))
      .toList();
  if (protos.length > 1) {
    throw FormatException(
        "violation: multiple protocol flags: ${protos.join(" ")}");
  }
  final String proto = protos.isEmpty ? "http" : protos.first;
  final HeimdallId id =
      HeimdallId(args.positional.isEmpty ? "default" : args.positional.first);
  final server = HeimdallServer(ServerConfig(
    id: id,
    proto: proto,
    root: args.options["root"] ?? "$_home/storage/shared",
    port: int.parse(args.options["port"] ?? "8004"),
    authorizedKeysPath: _uriToPath(
        args.options["authorized-keys"] ?? "$_home/.ssh/authorized_keys"),
  ));
  await server.start();
}

HeimdallClient _client(Args args) {
  if (args.positional.isEmpty) {
    throw const FormatException("missing remote <id>");
  }
  final id = args.positional.first;
  final remote = RemoteStore.defaultStore().lookup(HeimdallId(id));
  if (remote == null) {
    throw FormatException(
        "unknown remote id: $id (bind it with: hd remote add $id <host>)");
  }
  return HeimdallClient(remote, keyOption: args.options["key"]);
}

void _printResult(Map<String, Object?> result) {
  final entries = result["entries"];
  if (entries is List) {
    for (final entry in entries) {
      final map = entry as Map<String, Object?>;
      stdout.writeln("${map["type"]}\t${map["name"]}");
    }
    return;
  }
  final output = result["output"];
  if (output is String) {
    if (output.isNotEmpty) stdout.writeln(output);
    return;
  }
  for (final entry in result.entries) {
    if (entry.key == "ok" || entry.key == "data") continue;
    stdout.writeln("${entry.key}: ${entry.value}");
  }
}

Future<void> _opCommand(String command, Args args) async {
  final client = _client(args);
  final rest = args.positional.sublist(1);
  Map<String, Object?> request;
  switch (command) {
    case "ping":
      request = <String, Object?>{"op": "ping"};
    case "stat":
      request = <String, Object?>{"op": "stat"};
    case "list":
    case "meta":
    case "rm":
      request = <String, Object?>{"op": command, "target": rest[0]};
    case "mv":
      request = <String, Object?>{
        "op": "mv",
        "target": rest[0],
        "to": rest[1],
      };
    case "put":
    case "add":
      final List<int> data;
      final fromUri = args.options["i"];
      if (fromUri != null) {
        data = await File(_uriToPath(fromUri)).readAsBytes();
      } else if (rest.length >= 2) {
        data = args.flags.contains("h")
            ? _decodeHex(rest[1])
            : base64Decode(rest[1]);
      } else {
        throw const FormatException(
            "put/add need <data> (--b|--h) or --i <fs-from-uri>");
      }
      request = <String, Object?>{
        "op": command,
        "target": rest[0],
        "data": base64Encode(data),
        "enc": args.options["enc"],
      };
    case "get":
      final result = await client.op(<String, Object?>{
        "op": "get",
        "target": rest[0],
        "enc": args.options["enc"],
      });
      final data = base64Decode(result["data"] as String);
      final toPath = _uriToPath(rest[1]);
      final file = File(toPath);
      if (await FileSystemEntity.isDirectory(toPath)) {
        throw const FormatException("destination is a directory");
      }
      await file.parent.create(recursive: true);
      await file.writeAsBytes(data);
      stdout.writeln("wrote ${data.length} B to $toPath");
      return;
    default:
      throw FormatException("unknown command: $command");
  }
  _printResult(await client.op(request));
}

List<int> _decodeHex(String text) {
  final clean = text.replaceAll(RegExp(r"\s"), "");
  if (clean.length.isOdd) {
    throw const FormatException("hex data has odd length");
  }
  return <int>[
    for (int i = 0; i < clean.length; i += 2)
      int.parse(clean.substring(i, i + 2), radix: 16),
  ];
}

Future<void> _lock(Args args) async {
  final client = _client(args);
  final target = args.positional[1];
  final socket = await client.connectSession();
  final responses = StreamController<Map<String, Object?>>();
  socket.listen((Object? message) {
    responses.add(jsonDecode(message as String) as Map<String, Object?>);
  });
  socket.add(jsonEncode(<String, Object?>{
    "op": "lock",
    "target": target,
    "share": args.flags.contains("share"),
  }));
  final result = await responses.stream.first;
  if (result["ok"] != true) {
    await socket.close();
    throw FormatException("lock failed: ${result["error"]}");
  }
  stdout.writeln("locked $target"
      "${args.flags.contains("share") ? " (shared)" : " (exclusive)"}; "
      "press Enter or close stdin to free");
  // The lock is owned by this session/process (Rust-like): it is
  // freed explicitly here on stdin EOF, or automatically when the
  // connection drops.
  await stdin.first.catchError((_) => <int>[]);
  socket.add(jsonEncode(<String, Object?>{"op": "free", "target": target}));
  await Future<void>.delayed(const Duration(milliseconds: 100));
  await socket.close();
  stdout.writeln("freed $target");
}

Future<void> _gitCommand(String command, Args args) async {
  final client = _client(args);
  final rest = args.positional.sublist(1);
  final request = <String, Object?>{
    "op": "git",
    "sub": command,
    "target": rest[0],
    if (rest.length >= 2)
      "arg": command == "commit" ? rest.sublist(1).join(" ") : rest[1],
    if (rest.length >= 3) "arg2": rest[2],
    if (args.flags.contains("force")) "force": true,
    if (args.options["lim"] != null) "limit": int.parse(args.options["lim"]!),
    if (args.options["push"] != null) "arg2": args.options["push"],
  };
  _printResult(await client.op(request));
}

Future<void> _remote(List<String> args) async {
  if (args.isEmpty) {
    throw const FormatException("usage: hd remote <add|delete|show|list> ...");
  }
  final store = RemoteStore.defaultStore();
  final sub = args.first;
  final parsed = _parse(args.sublist(1));
  switch (sub) {
    case "add":
      final remote = Remote(
        id: HeimdallId(parsed.positional[0]),
        host: parsed.positional[1],
        port: int.parse(parsed.options["port"] ?? "8004"),
        proto: parsed.options["proto"] ?? "http",
        keyPath: parsed.options["key"],
      );
      store.save(remote);
      stdout
          .writeln("bound ${remote.id.value} -> ${remote.host}:${remote.port} "
              "(${remote.proto})");
    case "delete":
      final deleted = store.delete(HeimdallId(parsed.positional[0]));
      stdout.writeln(deleted
          ? "deleted ${parsed.positional[0]}"
          : "no such remote: ${parsed.positional[0]}");
      if (!deleted) exitCode = 1;
    case "show":
      final remote = store.lookup(HeimdallId(parsed.positional[0]));
      if (remote == null) {
        stdout.writeln("no such remote: ${parsed.positional[0]}");
        exitCode = 1;
      } else {
        stdout.writeln("id: ${remote.id.value}");
        stdout.writeln("host: ${remote.host}");
        stdout.writeln("port: ${remote.port}");
        stdout.writeln("proto: ${remote.proto}");
        stdout.writeln("key: ${remote.keyPath ?? "(default)"}");
      }
    case "list":
      for (final id in store.loadAll().keys) {
        stdout.writeln(id.value);
      }
    default:
      throw FormatException("unknown remote subcommand: $sub");
  }
}

Future<void> main(List<String> args) async {
  if (args.isEmpty) {
    stderr.writeln("usage: hd <serve|list|meta|lock|free|put|add|get|rm|mv|"
        "gnew|pull|push|commit|gstat|stage|unstage|mkbc|rmbc|lsbc|swbc|"
        "glog|gdiff|remote|ssh|ping|stat|massage|do418|do2324> ...");
    exitCode = 64;
    return;
  }
  final command = args.first;
  try {
    final parsed = _parse(args.sublist(1));
    switch (command) {
      case "serve":
        await _serve(parsed);
      case "remote":
        await _remote(args.sublist(1));
      case "ssh":
        final sub = parsed.positional.isEmpty ? "" : parsed.positional.first;
        throwSshNotImplemented("hd ssh $sub");
      case "lock":
        await _lock(parsed);
      case "free":
        stderr.writeln("hd free: locks are owned by the locking session "
            "(the hd lock process); free is its early release, so a "
            "separate process owns nothing to free");
        exitCode = 1;
      case "put":
        // Legacy form: hd put [--key <k>] <url> <local-file>
        if (parsed.positional.isNotEmpty &&
            (parsed.positional.first.startsWith("http://") ||
                parsed.positional.first.startsWith("https://"))) {
          exitCode = await legacyPut(parsed.positional, parsed.options["key"]);
        } else {
          await _opCommand(command, parsed);
        }
      case "list":
      case "meta":
      case "add":
      case "get":
      case "rm":
      case "mv":
      case "ping":
      case "stat":
        await _opCommand(command, parsed);
      case "gnew":
      case "pull":
      case "push":
      case "commit":
      case "gstat":
      case "stage":
      case "unstage":
      case "mkbc":
      case "rmbc":
      case "lsbc":
      case "swbc":
      case "glog":
      case "gdiff":
        await _gitCommand(command, parsed);
      case "massage":
        stdout.writeln("massaging the owner of ${parsed.positional.first} "
            "... done. (冗談系)");
      case "do418":
        stdout.writeln("brewing tea for the owner of "
            "${parsed.positional.first} ... 418 I am a teapot. (冗談系)");
      case "do2324":
        stdout.writeln("brewing coffee for the owner of "
            "${parsed.positional.first} ... done (HTCPCP). (冗談系)");
      default:
        stderr.writeln("unknown command: $command");
        exitCode = 64;
    }
  } on SshNotImplementedException catch (e) {
    stderr.writeln("$e");
    exitCode = 69;
  } on FormatException catch (e) {
    stderr.writeln("error: ${e.message}");
    exitCode = 64;
  } catch (e) {
    stderr.writeln("error: $e");
    exitCode = 1;
  }
}
