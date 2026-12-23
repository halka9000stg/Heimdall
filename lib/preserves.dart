/// CRS `preserves`: a map from path to prohibited operations.
///
/// The prohibition string is one or more of `R` (read), `W` (write),
/// `X` (execute), `D` (delete), in that order. A directory path
/// extends to everything under it, unless a more specific entry
/// overrides it.
class Preserves {
  /// Normalized root-relative path -> prohibition string.
  final Map<String, String> entries;

  /// Creates preserves from a path-to-prohibition map.
  const Preserves(this.entries);

  /// No prohibitions.
  static const Preserves none = Preserves(<String, String>{});

  /// The prohibition string applying to [relativePath] (root-relative,
  /// `/`-separated, no leading slash), or null when nothing applies.
  /// The longest matching entry wins, so a specific entry overrides
  /// an ancestor directory entry.
  String? prohibitionFor(String relativePath) {
    final path = normalizeRelative(relativePath);
    String? best;
    int bestLength = -1;
    for (final entry in this.entries.entries) {
      final key = normalizeRelative(entry.key);
      final applies = key.isEmpty || path == key || path.startsWith("$key/");
      if (applies && key.length > bestLength) {
        best = entry.value;
        bestLength = key.length;
      }
    }
    return best;
  }

  /// Whether [operation] (R/W/X/D) is prohibited on the path.
  bool isProhibited(String relativePath, String operation) {
    final prohibition = prohibitionFor(relativePath);
    return prohibition != null && prohibition.contains(operation);
  }

  /// Normalizes a root-relative path.
  static String normalizeRelative(String path) {
    String result = path.replaceAll("\\", "/");
    while (result.startsWith("/")) {
      result = result.substring(1);
    }
    while (result.endsWith("/") && result.isNotEmpty) {
      result = result.substring(0, result.length - 1);
    }
    if (result == ".") return "";
    return result;
  }

  /// Validates a prohibition string; throws [FormatException].
  static void validate(String value) {
    const order = "RWXD";
    int last = -1;
    for (final char in value.split("")) {
      final index = order.indexOf(char);
      if (index < 0 || index <= last) {
        throw FormatException(
            "invalid preserves prohibition: \"$value\" (expected R/W/X/D in order)");
      }
      last = index;
    }
    if (value.isEmpty) {
      throw const FormatException("empty preserves prohibition");
    }
  }
}
