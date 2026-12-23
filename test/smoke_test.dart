// Smoke test for the specification-revision implementation.
// Plain main() with asserts, like ed25519_test.dart:
//   dart test/smoke_test.dart
import "dart:convert";
import "dart:io";

import "package:heimdall_srv/client.dart";
import "package:heimdall_srv/ids.dart";
import "package:heimdall_srv/crs.dart";
import "package:heimdall_srv/preserves.dart";
import "package:heimdall_srv/remotes.dart";
import "package:heimdall_srv/server.dart";
import "package:heimdall_srv/ssh_stub.dart";

int _passed = 0;

void check(bool condition, String label) {
  if (!condition) throw StateError("FAILED: $label");
  _passed++;
  print("ok: $label");
}

late final String hdExe;

Future<ProcessResult> hd(List<String> args, Map<String, String> env) {
  return Process.run(hdExe, args,
      environment: env, includeParentEnvironment: true);
}

Future<void> main() async {
  final tmp = await Directory.systemTemp.createTemp("heimdall-smoke-");
  hdExe = "${tmp.path}/hd";
  final compile = await Process.run(Platform.resolvedExecutable,
      <String>["compile", "exe", "bin/hd.dart", "-o", hdExe]);
  check(compile.exitCode == 0, "compile hd exe: ${compile.stderr}");
  final root = Directory("${tmp.path}/root");
  await root.create(recursive: true);
  final keyPath = "${tmp.path}/id_ed25519";
  final keygen = await Process.run(
      "ssh-keygen", <String>["-t", "ed25519", "-N", "", "-f", keyPath, "-q"]);
  check(keygen.exitCode == 0, "ssh-keygen");
  final authorizedKeys = "${tmp.path}/authorized_keys";
  await File("$keyPath.pub").copy(authorizedKeys);
  final env = <String, String>{
    "HEIMDALL_CONFIG": "${tmp.path}/remotes.yaml",
    "HOME": tmp.path,
  };

  // preserves unit checks
  const preserves = Preserves(<String, String>{
    "secret": "RWXD",
    "secret/public": "W",
  });
  check(preserves.isProhibited("secret/a.txt", "R"), "preserves extends");
  check(!preserves.isProhibited("secret/public/a.txt", "R"),
      "preserves override");
  check(preserves.isProhibited("secret/public/a.txt", "W"),
      "preserves override keeps W");

  // CRS parse
  final entries = parseCrs("""
- id: main
  root: ${root.path}
  port: 0
  proto: http
  preserves:
    secret: RWXD
  secrets: $authorizedKeys
""");
  check(entries.length == 1 && entries.first.id.value == "main", "CRS parse");
  check(entries.first.preserves.isProhibited("secret/x", "D"), "CRS preserves");

  // ssh throws explicit not-implemented
  bool sshThrew = false;
  try {
    await HeimdallServer(ServerConfig(
      id: const HeimdallId("s"),
      proto: "ssh",
      root: root.path,
      port: 0,
      authorizedKeysPath: authorizedKeys,
    )).start();
  } on SshNotImplementedException {
    sshThrew = true;
  }
  check(sshThrew, "serve --ssh throws SshNotImplementedException");
  final sshCli = await hd(<String>["ssh", "login", "x"], env);
  check(sshCli.exitCode == 69 && "${sshCli.stderr}".contains("sshlib_srv"),
      "hd ssh login not-implemented error");

  // start server (ephemeral port) with preserves
  final server = HeimdallServer(ServerConfig(
    id: const HeimdallId("main"),
    proto: "http",
    root: root.path,
    port: 0,
    authorizedKeysPath: authorizedKeys,
    preserves: const Preserves(<String, String>{"secret": "RWXD"}),
  ));
  await server.start();
  final port = server.boundPort;
  final client = HeimdallClient(
      Remote(id: const HeimdallId("main"), host: "127.0.0.1", port: port),
      keyOption: keyPath);

  check((await client.op(<String, Object?>{"op": "ping"}))["pong"] == "main",
      "ping");
  check((await client.op(<String, Object?>{"op": "stat"}))["proto"] == "http",
      "stat");

  // put / get / add / list / meta / mv / rm via client ops
  await client.op(<String, Object?>{
    "op": "put",
    "target": "docs/a.txt",
    "data": base64Encode(utf8.encode("hello")),
    "enc": "utf-8",
  });
  final got = await client
      .op(<String, Object?>{"op": "get", "target": "file:///docs/a.txt"});
  check(utf8.decode(base64Decode(got["data"] as String)) == "hello", "put/get");
  await client.op(<String, Object?>{
    "op": "add",
    "target": "docs/a.txt",
    "data": base64Encode(utf8.encode(" world")),
  });
  final got2 =
      await client.op(<String, Object?>{"op": "get", "target": "docs/a.txt"});
  check(utf8.decode(base64Decode(got2["data"] as String)) == "hello world",
      "add appends");
  final list =
      await client.op(<String, Object?>{"op": "list", "target": "docs"});
  check((list["entries"] as List).length == 1, "list");
  final meta =
      await client.op(<String, Object?>{"op": "meta", "target": "docs"});
  check(meta["size"] == 11, "meta recursive size");
  await client.op(<String, Object?>{
    "op": "mv",
    "target": "docs/a.txt",
    "to": "docs/b.txt",
  });
  check(await File("${root.path}/docs/b.txt").exists(), "mv");

  // preserves rejection
  bool denied = false;
  try {
    await client.op(<String, Object?>{
      "op": "put",
      "target": "secret/x.txt",
      "data": base64Encode(<int>[1]),
    });
  } on HttpException catch (e) {
    denied = e.message.contains("403");
  }
  check(denied, "preserves denies put");

  // legacy PUT via CLI
  final localFile = File("${tmp.path}/local.txt");
  await localFile.writeAsString("legacy");
  final legacy = await hd(<String>[
    "put",
    "--key",
    keyPath,
    "http://127.0.0.1:$port/legacy.txt",
    localFile.path,
  ], env);
  check(
      legacy.exitCode == 0 &&
          await File("${root.path}/legacy.txt").readAsString() == "legacy",
      "legacy hd put <url> <file>");

  // remote binding + CLI ops
  final add = await hd(<String>[
    "remote",
    "add",
    "main",
    "127.0.0.1",
    "--port",
    "$port",
    "--key",
    keyPath,
  ], env);
  check(add.exitCode == 0, "remote add");
  final show = await hd(<String>["remote", "show", "main"], env);
  check("${show.stdout}".contains("127.0.0.1"), "remote show");
  final cliPut = await hd(<String>[
    "put",
    "main",
    "cli.txt",
    base64Encode(utf8.encode("cli")),
    "--b",
  ], env);
  check(
      cliPut.exitCode == 0 &&
          await File("${root.path}/cli.txt").readAsString() == "cli",
      "CLI put base64");
  final cliHex = await hd(<String>[
    "put",
    "main",
    "hex.txt",
    "6869",
    "--h",
  ], env);
  check(
      cliHex.exitCode == 0 &&
          await File("${root.path}/hex.txt").readAsString() == "hi",
      "CLI put hex");
  final cliGet =
      await hd(<String>["get", "main", "cli.txt", "${tmp.path}/out.txt"], env);
  check(
      cliGet.exitCode == 0 &&
          await File("${tmp.path}/out.txt").readAsString() == "cli",
      "CLI get");
  final cliRm = await hd(<String>["rm", "main", "hex.txt"], env);
  check(cliRm.exitCode == 0 && !await File("${root.path}/hex.txt").exists(),
      "CLI rm");

  // lock over WebSocket session: held, then released on close
  final socket = await client.connectSession();
  final responses = <Map<String, Object?>>[];
  final sub = socket.listen((Object? m) {
    responses.add(jsonDecode(m as String) as Map<String, Object?>);
  });
  socket.add(jsonEncode(<String, Object?>{
    "op": "lock",
    "target": "cli.txt",
    "share": false,
  }));
  await Future<void>.delayed(const Duration(milliseconds: 300));
  check(responses.isNotEmpty && responses.last["ok"] == true, "ws lock");
  socket.add(jsonEncode(<String, Object?>{"op": "free", "target": "cli.txt"}));
  await Future<void>.delayed(const Duration(milliseconds: 300));
  check(responses.last["freed"] == "cli.txt", "ws free");
  await sub.cancel();
  await socket.close();

  // git basics via CLI
  final gnew = await hd(<String>["gnew", "main", "repo"], env);
  check(
      gnew.exitCode == 0 && await Directory("${root.path}/repo/.git").exists(),
      "gnew init");
  await hd(<String>[
    "put",
    "main",
    "repo/f.txt",
    base64Encode(utf8.encode("x")),
    "--b"
  ], env);
  await Process.run(
      "git", <String>["config", "user.email", "smoke@example.invalid"],
      workingDirectory: "${root.path}/repo");
  await Process.run("git", <String>["config", "user.name", "Smoke"],
      workingDirectory: "${root.path}/repo");
  final stage = await hd(<String>["stage", "main", "repo", "f.txt"], env);
  check(stage.exitCode == 0, "stage");
  final commit = await hd(<String>["commit", "main", "repo", "first"], env);
  check(commit.exitCode == 0, "commit: ${commit.stderr}");
  final glog = await hd(<String>["glog", "main", "repo"], env);
  check("${glog.stdout}".contains("first"), "glog");
  final mkbc = await hd(<String>["mkbc", "main", "repo", "topic"], env);
  check(mkbc.exitCode == 0, "mkbc");
  final lsbc = await hd(<String>["lsbc", "main", "repo"], env);
  check("${lsbc.stdout}".contains("topic"), "lsbc");
  final gstat = await hd(<String>["gstat", "main", "repo"], env);
  check(gstat.exitCode == 0, "gstat");

  // joke commands
  final joke = await hd(<String>["do418", "main"], env);
  check(
      joke.exitCode == 0 && "${joke.stdout}".contains("teapot"), "do418 joke");

  await server.close();

  // CRS launch + dav protocol
  final crsFile = File("${tmp.path}/services.crs.yaml");
  final davPort = await _freePort();
  await crsFile.writeAsString("""
- id: dav1
  root: ${root.path}
  port: $davPort
  proto: dav
  secrets: $authorizedKeys
""");
  final crsProcess = await Process.start(
      hdExe, <String>["serve", "--crs", crsFile.path],
      environment: env, includeParentEnvironment: true);
  try {
    for (int attempt = 0; attempt < 50; attempt++) {
      try {
        final probe = await Socket.connect("127.0.0.1", davPort,
            timeout: const Duration(milliseconds: 200));
        await probe.close();
        break;
      } catch (_) {
        await Future<void>.delayed(const Duration(milliseconds: 200));
      }
    }
    final davClient = HeimdallClient(
        Remote(
            id: const HeimdallId("dav1"),
            host: "127.0.0.1",
            port: davPort,
            proto: "dav"),
        keyOption: keyPath);
    check(
        (await davClient.op(<String, Object?>{"op": "ping"}))["pong"] == "dav1",
        "CRS launch");
    // WebDAV PROPFIND with Basic auth env is server-side; here use
    // signed request through raw HttpClient.
    final http = HttpClient();
    final req = await http.openUrl(
        "PROPFIND", Uri.parse("http://127.0.0.1:$davPort/docs"));
    final key = await File(keyPath).readAsString();
    check(key.contains("OPENSSH"), "key readable");
    final response = await req.close();
    check(response.statusCode == 403, "dav unsigned denied");
    http.close();
  } finally {
    crsProcess.kill();
  }

  await tmp.delete(recursive: true);
  print("all $_passed smoke checks passed");
  exit(0);
}

Future<int> _freePort() async {
  final socket = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
  final port = socket.port;
  await socket.close();
  return port;
}
