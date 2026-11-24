# mac-secrets

A Go rewrite of [loteoo/ks](https://github.com/loteoo/ks) — a macOS Keychain-backed secrets manager.

Reference implementation (cloned): `/Users/brianineza/Documents/projects/oss/ks`

## Planned features
- Projects and environments grouping, managed via SQLite
- Password / Touch ID required to decrypt secrets
- Stores the first 3 characters of each secret as a hint
- Records when each secret was added and removed
