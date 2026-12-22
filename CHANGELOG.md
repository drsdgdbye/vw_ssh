# Changelog

## Unreleased

- Support dotted SSH aliases, including in recovery archives. Reject aliases
  differing only by case to avoid ambiguous OpenSSH Host matches.
- Support one managed SSH gateway via the optional `jump` alias. Regenerate
  SSH configuration after changing profiles.

## 0.3.0

- Before switching versions, lock the previous installation in its original environment.
  Run `unlock` and regenerate `ssh_config` with `config` after upgrading.
- `unlock` now handles first login; `login` is an alias. Use `--help` instead of `help`.
- Reject stale connection settings, isolate Python module lookup from the current directory,
  replace rotated agent identities, and coordinate parallel loads and locking.
- Report local session presence and loaded keys. Use stable socket paths across shells.
- Restore atomically, support `recover --legacy-file` for incomplete v1 archives,
  fetch shared backup keys once, and limit release processing to current artifacts.

## 0.2.0

- Refresh a stale public key during `config` after verifying the rotated vault key.
- Keep clearing SSH agents if one fails to respond during `lock`.
- Reject oversized recovery archives before writing them.
- Remove bundled login-management MCP and bulk loading. `load ALIAS` now always
  names a connection; use `load --legacy` for a standalone identity.
- Document running directly from a checkout and connecting through an agent's shell.

## 0.1.0

- Standalone pipx package for Linux/macOS; no preconfigured personal data.
- Separate optional MCP account profile and collection-scoped login CRUD.
- Private initialization, inactive templates, discover, diagnostics and detailed help.
- Explicit-lock SSH sessions, load-all, statuses and direct OpenSSH socket handoff.
- Versioned encrypted v2 archives, verification, clean-home restoration and v1 reading.
- Manual connection-transfer procedure; no automatic migration or remote changes.
