#!/usr/bin/env bash
# The server must not be able to decrypt anything, so it must not even link code that
# could. Fails if any MLS, AEAD, HPKE or encrypted-database crate is in the server's
# normal (non-dev) dependency tree. Signature verification (p256, ed25519-dalek) and
# TLS are allowed.
set -euo pipefail
cd "$(dirname "$0")/.."
banned='^(openmls[a-z_-]*|sotto-mls|sotto-identity|sotto-core|hpke[a-z-]*|hpke-rs[a-z-]*|chacha20poly1305|aes-gcm|aes-gcm-siv|xsalsa20poly1305|crypto_box|age|rusqlite|libsqlite3-sys) v'
# Resolve the tree first, so a cargo failure fails the check instead of reading as "none found".
tree=$(cargo tree --locked --workspace -e normal --prefix none)
found=$(printf '%s\n' "$tree" | sort -u | grep -E "$banned" || true)
if [ -n "$found" ]; then
  echo "Decryption-capable crates in the server's dependency tree:" >&2
  echo "$found" >&2
  exit 1
fi
echo "OK: no decryption crates in the server build."
