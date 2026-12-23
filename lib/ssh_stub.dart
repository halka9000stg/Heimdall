/// Thrown where SSH support depends on the unfinished sshlib_srv
/// wrapper library. The SSH protocol (server, client, ssh
/// login/logout) is not implemented until that library is ready.
class SshNotImplementedException implements Exception {
  /// What was attempted (server, login, ...).
  final String what;

  /// Creates the exception for [what].
  const SshNotImplementedException(this.what);

  @override
  String toString() =>
      "SSH is not implemented yet (waiting for sshlib_srv): $what";
}

/// Throws [SshNotImplementedException] for [what].
Never throwSshNotImplemented(String what) =>
    throw SshNotImplementedException(what);
