## 0.2.0

- Implement the specification revision (`docs/spec.md`): http / ws /
  dav protocols, client operations, git commands, remote bindings,
  CRS recipes with preserves, and session-owned file locks.
- ssh throws `SshNotImplementedException` until sshlib_srv is ready.
- Legacy `hd serve` / `hd put <url> <file>` keep working.

## 0.1.2

- Move `lib/src/` to `lib/` (src was excluded by ignore rules when publishing).

## 0.1.1

- Fix published archive missing `lib/src/` (add `.pubignore`).

## 0.1.0

- Initial release.
