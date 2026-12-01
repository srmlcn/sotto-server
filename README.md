# sotto-server

Server side of Sotto, an end-to-end encrypted chat app whose promise is "we run the
servers and we provably can't read anything." The servers route and hold ciphertext.
They never get a key.

## Status: milestone 3 (local DMs)

`sotto-server` runs the **delivery service** (`crates/delivery`):

- **Device mailboxes.** Clients post MLS ciphertext addressed to a device ID. It waits in
  that device's mailbox until the device fetches and acknowledges it (then it is
  deleted), or for 30 days. Queued entries hold the payload, its size and arrival time.
  There is no sender field; the sender is authenticated only to stop anonymous flooding.
- **Key-package directory.** Each device publishes one-time MLS key packages with its
  device certificate. The server checks the certificate's signature so nobody can fill
  someone else's directory. Clients still verify every package themselves.
- **Sign-in** is a signed challenge: the device signs a random challenge with its P-256
  device key and gets a one-hour session token.
- **Debug view** (`--debug-view`, loopback only): `/debug` shows every queued ciphertext
  as a hex dump and `/debug.json` as raw data, so anyone can see there's nothing readable.

Not yet: QUIC transport (plain HTTP for now, for local development), persistent
storage (state is in memory; clients re-publish key packages when they reconnect),
sealed-sender delivery tokens and rate limits (milestone 5), the key transparency log
(milestone 4), blobs, SFU and push.

![The debug view: queued ciphertext per device, no senders](docs/debug-view.png)

## Run it

```sh
cargo run --release -p sotto-server -- --debug-view
# sotto-server 0.1.0 listening on http://127.0.0.1:8787
# debug view: http://127.0.0.1:8787/debug
```

Then start two copies of the desktop app with different data directories (see the
[desktop README](https://github.com/srmlcn/sotto-desktop)) and message between them.

## API

JSON over HTTP. Binary fields are standard base64; keys and IDs are lowercase base32,
as clients print them. Everything except `/health`, `/v1/auth/*` and `/debug*` needs
`Authorization: Bearer <token>`.

| Route | Does |
| --- | --- |
| `POST /v1/auth/challenge` | → `{challenge}` (32 random bytes, valid 60 s, single use) |
| `POST /v1/auth/session` | `{deviceKey, challenge, signature}` → `{token, deviceId, expiresInSecs}`. The signature is DER ECDSA P-256 over `sotto/delivery-auth/v1 ‖ challenge`. |
| `PUT /v1/key-packages` | `{certificate, keyPackages[]}` → `{count}`. Certificate must be for the signed-in device. |
| `GET /v1/key-packages/count` | → `{count}` waiting for this device |
| `POST /v1/key-packages/claim` | `{account}` → `{keyPackages: [{deviceId, keyPackage}]}`, one per device, each used once |
| `POST /v1/messages` | `{messages: [{to, payload}]}` → `{accepted}` |
| `GET /v1/mailbox?wait=N` | → `{messages: [{id, payload, receivedAtMs}]}`; waits up to N s (max 30) when empty |
| `POST /v1/mailbox/ack` | `{ids[]}` → `{accepted}`; deletes them |

## Rules

- No decryption code in the server build: `scripts/check-no-decryption.sh` fails CI if an
  MLS, AEAD, HPKE or encrypted-database crate appears in the dependency tree. The only
  cryptography here is signature verification.
- `unsafe_code` is forbidden. Request logging is off.
- The certificate and sign-in byte layouts are frozen formats shared with
  `sotto-identity` in [sotto-core](https://github.com/srmlcn/sotto-core); they're
  re-implemented here so the server never links client key-handling code.

## Develop

```sh
cargo test
cargo clippy --all-targets -- -D warnings
./scripts/check-no-decryption.sh
```
