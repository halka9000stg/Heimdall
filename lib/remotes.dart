import "dart:io";

import "package:yaml/yaml.dart";

import "ids.dart";

/// A bound remote (server) for client commands: `hd remote add`.
class Remote {
  /// Binding identifier.
  final HeimdallId id;

  /// Host name or address (optionally with a scheme).
  final String host;

  /// Port.
  final int port;

  /// Protocol: http, ws, dav, or ssh.
  final String proto;

  /// Bound private-key path; null means the default key.
  final String? keyPath;

  /// Creates a remote binding.
  const Remote({
    required this.id,
    required this.host,
    this.port = 8004,
    this.proto = "http",
    this.keyPath,
  });
}

/// Local store of remote bindings, kept as YAML.
///
/// Stored at `$HEIMDALL_CONFIG` when set, otherwise
/// `~/.config/heimdall/remotes.yaml`.
class RemoteStore {
  /// Path of the YAML store file.
  final String path;

  /// Creates a store at [path].
  const RemoteStore(this.path);

  /// The default store location.
  factory RemoteStore.defaultStore() {
    final String? override = Platform.environment["HEIMDALL_CONFIG"];
    if (override != null && override.isNotEmpty) return RemoteStore(override);
    final String home = Platform.environment["HOME"] ?? ".";
    return RemoteStore("$home/.config/heimdall/remotes.yaml");
  }

  /// Loads all bindings by id.
  Map<HeimdallId, Remote> loadAll() {
    final File file = File(this.path);
    if (!file.existsSync()) return <HeimdallId, Remote>{};
    final Object? decoded = loadYaml(file.readAsStringSync());
    if (decoded is! YamlMap) return <HeimdallId, Remote>{};
    final result = <HeimdallId, Remote>{};
    for (final MapEntry<Object?, Object?> entry in decoded.entries) {
      final HeimdallId id = HeimdallId("${entry.key}");
      final Object? value = entry.value;
      if (value is! YamlMap) continue;
      result[id] = Remote(
        id: id,
        host: "${value["host"]}",
        port: (value["port"] as num?)?.toInt() ?? 8004,
        proto: value["proto"] as String? ?? "http",
        keyPath: value["key"] as String?,
      );
    }
    return result;
  }

  /// Looks up one binding.
  Remote? lookup(HeimdallId id) => this.loadAll()[id];

  /// Saves (or overwrites) one binding.
  void save(Remote remote) {
    final Map<HeimdallId, Remote> all = this.loadAll();
    all[remote.id] = remote;
    this._write(all);
  }

  /// Deletes one binding; returns whether it existed.
  bool delete(HeimdallId id) {
    final Map<HeimdallId, Remote> all = this.loadAll();
    if (all.remove(id) == null) return false;
    this._write(all);
    return true;
  }

  void _write(Map<HeimdallId, Remote> all) {
    final File file = File(this.path);
    file.parent.createSync(recursive: true);
    final StringBuffer buffer = StringBuffer();
    for (final Remote remote in all.values) {
      buffer
        ..writeln("${remote.id.value}:")
        ..writeln("  host: ${remote.host}")
        ..writeln("  port: ${remote.port}")
        ..writeln("  proto: ${remote.proto}");
      if (remote.keyPath != null) {
        buffer.writeln("  key: ${remote.keyPath}");
      }
    }
    file.writeAsStringSync(buffer.toString());
  }
}
