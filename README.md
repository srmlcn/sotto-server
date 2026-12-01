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
- **Transport: QUIC** (UDP), which always encrypts with TLS 1.3. On first start the
  server creates a TLS key in `--data-dir` and a self-signed certificate, and prints
  the key's **pin** (base64url SHA-256 of its public key). Clients trust it by pin, not
  by certificate authority, so nobody has to buy or request a certificate. See
  [Server trust](#server-trust).
- **Debug view** (`--debug-view`, loopback only): `/debug` shows every queued ciphertext
  as a hex dump and `/debug.json` as raw data, so anyone can see there's nothing readable.
  It's plain HTTP (TCP, same port number) so a browser can open it.

Not yet: persistent
storage (state is in memory; clients re-publish key packages when they reconnect),
sealed-sender delivery tokens and rate limits (milestone 5), the key transparency log
(milestone 4), blobs, SFU and push.

![The debug view: queued ciphertext per device, no senders](docs/debug-view.png)

## Run it

```sh
cargo run --release -p sotto-server -- --debug-view
# sotto-server 0.1.0 listening on sotto://127.0.0.1:8787 (QUIC)
# server key pin: 3q2-7w...
# debug view: http://127.0.0.1:8787/debug
```

The key is kept in `./sotto-server-data/` (change with `--data-dir`). Keep it: a new
key looks like an impostor to clients that already pinned the old one.

Then start two copies of the desktop app with different data directories (see the
[desktop README](https://github.com/srmlcn/sotto-desktop)) and message between them.

## Server trust

How a client decides it's talking to the real server:

1. **A pin in the address** (`sotto://chat.example.org:8787#<pin>`): only a server with
   that key is accepted. This is how a self-hosted server with no domain is shared.
2. **A certificate from a public CA** for the host name (Let's Encrypt, say): accepted
   the normal way. Not implemented on the server yet; it serves only its self-signed
   certificate.
3. **This machine** (`localhost`, `127.0.0.1`, `::1`) with neither: trusted on first
   connect and pinned from then on, like SSH. A changed key is refused.

Anything else is refused, with the server's pin in the error so it can be checked and
added.

Sotto's own hosted server is stricter: the app ships with exactly two pins, the live
key and an offline backup, and accepts nothing else (no CA certificates). Make both on
your own machine, never on a server or CI:

```sh
sotto-server keygen --out live-key     # copy live-key/tls-key.pem to the server's --data-dir
sotto-server keygen --out backup-key   # move backup-key/ to offline storage
```

Each prints a pin; both go in `PRODUCTION_PINS` in sotto-core. Rotation is in
sotto-desktop's RELEASING.md.

## API

Over QUIC with ALPN `sotto/1`. Each request is one bidirectional stream: the client
writes `{method, path, token?, body?}` as JSON and finishes; the server answers
`{status, body}` and finishes. The routes and status codes are HTTP's (the server runs
each request through the same router). Binary fields are standard base64; keys and IDs are lowercase base32,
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
  cryptography here is signature verification and the transport's TLS (QUIC), which
  protects the connection and never touches message contents.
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
