// Heimdall: HTTP file upload guarded by RFC 9421 HTTP Message
// Signatures, verified against sshd's authorized_keys.
//
//   hd serve [--port 8004] [--root <dir>] [--authorized-keys <file>]
//   hd put [--key <private-key>] <url> <local-file>
//
// The remote path is the URL path; the server writes under its root.

import 'dart:io';
import 'dart:typed_data';

import 'package:heimdall_srv/src/keys.dart';
import 'package:heimdall_srv/src/signature.dart';

String get _home => Platform.environment['HOME']!;

Map<String, String> _options(List<String> args) {
  final options = <String, String>{};
  for (var i = 0; i < args.length; i++) {
    if (args[i].startsWith('--') && i + 1 < args.length) {
      options[args[i].substring(2)] = args[++i];
    }
  }
  return options;
}

List<String> _positional(List<String> args) {
  final out = <String>[];
  for (var i = 0; i < args.length; i++) {
    if (args[i].startsWith('--')) {
      i++;
    } else {
      out.add(args[i]);
    }
  }
  return out;
}

Future<void> _serve(List<String> args) async {
  final options = _options(args);
  final port = int.parse(options['port'] ?? '8004');
  final root = options['root'] ?? '$_home/storage/shared';
  final authorizedKeysPath =
      options['authorized-keys'] ?? '$_home/.ssh/authorized_keys';
  final keys = loadAuthorizedKeys(authorizedKeysPath);
  stderr.writeln(
      'heimdall: ${keys.length} authorized key(s), root $root, port $port');
  final server = await HttpServer.bind(InternetAddress.anyIPv4, port);
  await for (final req in server) {
    try {
      if (req.method != 'PUT') {
        req.response.statusCode = HttpStatus.methodNotAllowed;
      } else {
        final builder = BytesBuilder();
        await for (final chunk in req) {
          builder.add(chunk);
        }
        final body = builder.takeBytes();
        final ok = verifyRequest(
          keys: keys,
          method: req.method,
          path: req.uri.path,
          body: body,
          authorization: req.headers.value('authorization') ?? '',
        );
        if (!ok) {
          req.response.statusCode = HttpStatus.forbidden;
          req.response.write('denied');
          stderr.writeln('denied: PUT ${req.uri.path}');
        } else {
          final file = File('$root${req.uri.path}');
          await file.parent.create(recursive: true);
          await file.writeAsBytes(body);
          req.response.write('ok');
          stderr.writeln('accepted: PUT ${req.uri.path} (${body.length} B)');
        }
      }
    } catch (e) {
      req.response.statusCode = HttpStatus.internalServerError;
      req.response.write('$e');
    }
    await req.response.close();
  }
}

Future<void> _put(List<String> args) async {
  final options = _options(args);
  final positional = _positional(args);
  if (positional.length != 2) {
    stderr.writeln('usage: hd put [--key <private-key>] <url> <local-file>');
    exitCode = 64;
    return;
  }
  final url = Uri.parse(positional[0]);
  final body = await File(positional[1]).readAsBytes();
  final key = loadPrivateKey(options['key'] ?? '$_home/.ssh/id_ed25519');
  final authorization = signRequest(
    seed: key.seed,
    publicKey: key.publicKey,
    method: 'PUT',
    path: url.path,
    body: body,
  );
  final client = HttpClient();
  client.findProxy = HttpClient.findProxyFromEnvironment;
  final req = await client.putUrl(url);
  req.headers.set('authorization', authorization);
  req.add(body);
  final response = await req.close();
  final text = await response.transform(const SystemEncoding().decoder).join();
  stdout.writeln('${response.statusCode} $text');
  if (response.statusCode != 200) exitCode = 1;
  client.close();
}

Future<void> main(List<String> args) async {
  if (args.isEmpty) {
    stderr.writeln('usage: hd <serve|put> ...');
    exitCode = 64;
    return;
  }
  switch (args.first) {
    case 'serve':
      await _serve(args.sublist(1));
    case 'put':
      await _put(args.sublist(1));
    default:
      stderr.writeln('unknown command: ${args.first}');
      exitCode = 64;
  }
}
