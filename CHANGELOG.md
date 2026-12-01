# Changelog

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
