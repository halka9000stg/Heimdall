import "dart:io";

import "package:yaml/yaml.dart";

import "ids.dart";
import "preserves.dart";

/// One server entry of a Construction Recipe of Services (CRS).
class CrsEntry {
  /// Service identifier (required in the recipe).
  final HeimdallId id;

  /// Document root; null means the default.
  final String? root;

  /// Port; null means the default.
  final int? port;

  /// Protocol: ssh, http, ws, or dav.
  final String proto;

  /// Path prohibitions enforced by the server.
  final Preserves preserves;

  /// authorized-keys file path; null means the default.
  final String? secrets;

  const CrsEntry({
    required this.id,
    this.root,
    this.port,
    this.proto = "http",
    this.preserves = Preserves.none,
    this.secrets,
  });
}

/// Parses a CRS document: a single-document YAML (`*.crs.yaml`)
/// whose top level is a list of maps with keys id (required), root,
/// port, proto, preserves (a nested map), and secrets.
List<CrsEntry> parseCrs(String text) {
  final Object? decoded = loadYaml(text);
  if (decoded is! YamlList) {
    throw const FormatException("CRS: top level must be a list of maps");
  }
  final entries = <CrsEntry>[];
  for (final Object? item in decoded) {
    if (item is! YamlMap) {
      throw const FormatException("CRS: each entry must be a map");
    }
    final Object? idValue = item["id"];
    if (idValue is! String || idValue.isEmpty) {
      throw const FormatException("CRS entry without required id");
    }
    final String proto = switch (item["proto"]) {
      null => "http",
      final String value => value,
      _ => throw FormatException("CRS entry $idValue: proto must be a string"),
    };
    if (!const <String>["ssh", "http", "ws", "dav"].contains(proto)) {
      throw FormatException("CRS entry $idValue: unknown proto \"$proto\"");
    }
    final Object? portValue = item["port"];
    final int? port = switch (portValue) {
      null => null,
      final int value => value,
      _ => throw FormatException("CRS entry $idValue: port must be an integer"),
    };
    final preserveMap = <String, String>{};
    final Object? preservesValue = item["preserves"];
    if (preservesValue != null) {
      if (preservesValue is! YamlMap) {
        throw FormatException("CRS entry $idValue: preserves must be a map");
      }
      for (final MapEntry<Object?, Object?> entry in preservesValue.entries) {
        final String path = "${entry.key}";
        final String prohibition = "${entry.value}";
        Preserves.validate(prohibition);
        preserveMap[path] = prohibition;
      }
    }
    String? optionalString(String key) => switch (item[key]) {
          null => null,
          final String value => value,
          _ =>
            throw FormatException("CRS entry $idValue: $key must be a string"),
        };
    entries.add(CrsEntry(
      id: HeimdallId(idValue),
      root: optionalString("root"),
      port: port,
      proto: proto,
      preserves: Preserves(preserveMap),
      secrets: optionalString("secrets"),
    ));
  }
  return entries;
}

/// Reads and parses the CRS file at [path] (a plain path or file URI).
List<CrsEntry> loadCrs(String path) {
  final String filePath =
      path.startsWith("file://") ? Uri.parse(path).toFilePath() : path;
  return parseCrs(File(filePath).readAsStringSync());
}
