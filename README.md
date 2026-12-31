# Feldjaeger

Feldjaeger is a local desktop control panel for managing remote Xray servers over SSH without exposing an admin web interface.

## Xray-core compatibility

Feldjäger 0.5.91-0 targets **Xray-core 26.12.31** on Linux with systemd. About and Copy Version Info show that development baseline. Discovery reports the actual server version. Check the selected release report in Xray Management before updating. For 26.12.31, confirm the per-file migration preview for Sudoku and XDRIVE before updating. Coordinate the settings with the peer. Unknown fields are preserved.

Saving requires a discovered Xray binary and configuration. Feldjäger tests the candidate before replacing the live file and verifies the installed configuration again. Keep the executable backup and matching configuration together for rollback. Binary backup uses GNU cp and cmp on the server. Directory validation uses find.

Updating to 26.12.31 requires root access, a regular executable and a complete JSON snapshot. Failed startup triggers automatic rollback. After a lost SSH connection, reconnect with the same administrative account to resume recovery. Until then the service may be unavailable. See the [migration guide and test results](docs/Xray-core-26.12.31.md) and [local acceptance scenarios](docs/acceptance/26.12.31/README.md). XDRIVE peers should run matching versions.

## Application logging

Feldjäger uses the Rust `tracing` ecosystem (`tracing`, `tracing-subscriber`, `tracing-appender`) for structured application diagnostics.

### Log location

| Platform | Path |
|---|---|
| Windows | `%LOCALAPPDATA%\Feldjaeger\logs\feldjaeger.log` |
| Linux | `~/.local/share/feldjaeger/logs/feldjaeger.log` |
| macOS | `~/Library/Application Support/Feldjaeger/logs/feldjaeger.log` |

If the primary path cannot be created, Feldjäger falls back to:

1. stderr and `feldjaeger.log` next to the executable
2. stderr only

Rotation is not implemented yet.

### Format

```text
2026-01-01 12:00:00 INFO ssh Connected to server
```

Each line contains a local timestamp, level, module target, and message.

### Levels

- `ERROR` — unrecoverable problems that block an operation
- `WARN` — recoverable problems
- `INFO` — normal application operations (default)
- `DEBUG` — diagnostic detail (enable with `RUST_LOG=debug`)

### Security

Logs must never contain SSH passwords, private key contents, passphrases, authentication tokens, VLESS UUIDs, Xray JSON payloads, or raw remote stdout/stderr.

### Scope

This covers Feldjäger application logs only. Xray runtime logs and the in-app Logs page viewer are out of scope for the current stage.


Remote write requirements: SFTP with POSIX rename v1, GNU cp for preserving
existing file ownership/mode/ACL, and write paths without symlink ancestors or
shared writable directories. Parents must belong to root or the SSH uid.
Privileged systemd unit writes additionally require Python 3 on the server;
unit bytes are streamed over SSH stdin into a root-owned private staging
directory. No helper daemon is installed. Unsupported environments fail closed.
