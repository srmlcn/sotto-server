# sotto-server

Server side of Sotto, an end-to-end encrypted chat app whose promise is "we run the
servers and we provably can't read anything." The servers route and hold ciphertext.
They never get a key.

## Status: milestone 5 (friends, groups, sealed sender, offline queue)

`sotto-server` runs the **delivery service** (`crates/delivery`):

- **Device mailboxes.** Clients post MLS ciphertext addressed to a device ID. It waits in
  that device's mailbox until the device fetches and acknowledges it (then it is
  deleted), or for 30 days, so a device that was offline catches up in order. Queued
  entries hold the payload, its size and arrival time. There is no sender field.
- **Sealed sender.** Everything sent to a conversation arrives on `POST /v1/sealed`
  with **no session**: each payload carries its recipient's *delivery token* instead.
  A device registers only the token's SHA-256 (`PUT /v1/mailbox/token`) and shares the
  token itself inside MLS, with friends and group members. So the server learns which
  mailbox a message goes to, never who sent it. Clients use a separate QUIC connection
  for sealed sends that never signs in. A full mailbox (10,000 messages) takes no more
  until its device catches up.
- **Friend requests** are the one send that comes from a signed-in device
  (`POST /v1/requests`), so they can be rate-limited: 20 a day per sending device,
  50 a day per receiving account. A request is the new DM's MLS Welcome plus the
  requester's delivery token; it carries no message text. It must reach the devices of
  exactly one account (as the key-package directory knows them), and it may hold only a
  Welcome and messages inside a direct message: never a commit or anything in a group,
  so this path can't get around commit ordering. (Spencer's decision: only friends can
  message each other.)
- **Group commit ordering.** A group can move to its next epoch once. The server reads
  the clear header every MLS `PrivateMessage` carries (group ID, epoch, content type),
  accepts the first commit it sees for each group and epoch, and answers `409` to any
  other, which queues nothing: that member processes the winner and tries again. A
  commit must also carry the group's *epoch key*: a secret derived from the MLS epoch
  it commits to, which only that epoch's members know. The server holds just its hash,
  learned from the commit before (the first commit it sees for a group sets it), and
  answers `403` without the right one. So someone who has left can't claim the group's
  next change, even though they still hold the others' delivery tokens. A
  commit claims its epoch only if the commit itself reaches at least one mailbox (a
  right token); if it reaches none, nothing in the send is queued, its Welcome
  included. A member alone in a group sends its commit to the people it adds. And
  epochs stay settled after the server forgets their commit (it keeps the last 256).
  Resending the winning commit is safe: mailboxes that already have it don't get it
  twice. A
  commit travels with the Welcome for anyone it adds, queued at the same moment, so
  nobody can message the newcomer before they've joined. Only `PrivateMessage` and
  `Welcome` are accepted sealed. Epoch keys are kept 400 days after a group's last
  change (in memory, like everything else for now).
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
- **Key transparency log** (`crates/kt-log`). Every device certificate and every
  username claim goes into an append-only Merkle log, and a sparse Merkle map holds each
  account's current devices and each username's current owner. Every signed tree head
  commits to both roots, so a lookup comes with a proof that the answer is the same one
  everyone else gets. Clients check each answer, keep the last head they trusted per
  server, demand a consistency proof for every newer one, and pass heads to each other
  inside their encrypted messages. A server that rewrites the log, rolls it back, or
  hands one person a different key than everyone else gets caught. Rules the log
  enforces: usernames are 3 to 32 of `a-z 0-9 _ .`, unique ignoring case, claimed by a
  device-signed request; after a rename the old name stays reserved for its previous
  owner for 30 days.
- **Debug view** (`--debug-view`, loopback only): `/debug` shows every queued ciphertext
  as a hex dump and `/debug.json` as raw data, so anyone can see there's nothing readable.
  It also lists the key log's entries, and counts what came in sealed versus as a
  friend request.
  It's plain HTTP (TCP, same port number) so a browser can open it.

Not yet: persistent storage for mailboxes and key packages (they are in memory, so a
restart empties mailboxes; clients re-publish key packages when they reconnect; the
key log is the one thing written to disk), private lookups (the server sees which
username or account is looked up), blobs, SFU and push.

What the server still learns, by design for now: who sends friend requests to whom
(that's the price of rate-limiting them), the IP address a sealed send comes from,
which mailboxes share a group (its ID is in the clear header), and message sizes
(padded to 64 bytes). A member who leaves a group still holds the others' delivery
tokens, so they could still fill those mailboxes with junk (which the members drop
unread); they can no longer change or stall the group.

![The debug view: queued ciphertext per device, no senders](docs/debug-view.png)

## Run it

```sh
cargo run --release -p sotto-server -- --debug-view
# sotto-server 0.1.0 listening on sotto://127.0.0.1:8787 (QUIC)
# server key pin: 3q2-7w...
# debug view: http://127.0.0.1:8787/debug
```

Everything the server keeps is in `./sotto-server-data/` (change with `--data-dir`):

| File | What it is | If it's lost |
| --- | --- | --- |
| `tls-key.pem`, `tls-cert.pem` | The server's TLS key and self-signed certificate | Clients that pinned the old key refuse the server |
| `kt-signing.key` | Signs the key log's tree heads | Every client warns that the log was rewritten |
| `kt-log.jsonl` | The key log, appended to as it grows | Every client warns that the log was rewritten |

Keep all of them, and back up `kt-signing.key` and `kt-log.jsonl` together: from a
client's point of view, a server that forgot its log is indistinguishable from one
that is lying about it.

Then start two copies of the desktop app with different data directories (see the
[desktop README](https://github.com/srmlcn/sotto-desktop)), make them friends and
message between them.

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
sotto-server keygen --out live-key     # copy live-key/* to the server's --data-dir
sotto-server keygen --out backup-key   # move backup-key/ to offline storage
```

`keygen` also makes a key log signing key (`kt-signing.key`) in the same folder. Only
the live one is used; the log key isn't pinned in the app, clients learn it on first
connect.

Each prints a pin; both go in `PRODUCTION_PINS` in sotto-core. Rotation is in
sotto-desktop's RELEASING.md.

## API

Over QUIC with ALPN `sotto/1`. Each request is one bidirectional stream: the client
writes `{method, path, token?, body?}` as JSON and finishes; the server answers
`{status, body}` and finishes. The routes and status codes are HTTP's (the server runs
each request through the same router). Binary fields are standard base64; keys and IDs are lowercase base32,
as clients print them. Everything except `/health`, `/v1/auth/*`, `/v1/sealed` and
`/debug*` needs `Authorization: Bearer <token>`.

| Route | Does |
| --- | --- |
| `POST /v1/auth/challenge` | → `{challenge}` (32 random bytes, valid 60 s, single use) |
| `POST /v1/auth/session` | `{deviceKey, challenge, signature}` → `{token, deviceId, expiresInSecs}`. The signature is DER ECDSA P-256 over `sotto/delivery-auth/v1 ‖ challenge`. |
| `PUT /v1/key-packages` | `{certificate, keyPackages[]}` → `{count}`. Certificate must be for the signed-in device. |
| `GET /v1/key-packages/count` | → `{count}` waiting for this device |
| `POST /v1/key-packages/claim` | `{account}` → `{keyPackages: [{deviceId, keyPackage}]}`, one per device, each used once |
| `PUT /v1/mailbox/token` | `{verifier}` → `{accepted}`: SHA-256 of this device's delivery token |
| `POST /v1/sealed` | **No session.** `{messages: [{to, token, payload}], epochKey?: {key, next}}` → `{accepted, rejected[], committed}` (rejected: mailboxes whose token didn't match, or that are full; committed: a commit in the send now holds its epoch). Payloads must be MLS `PrivateMessage` or `Welcome`. A send with a commit holds only that commit (to the other members) and its Welcome, and needs `epochKey` (the commit's epoch key and the SHA-256 of the next one) unless it resends a commit that already won; `409` if another commit for that group and epoch came first, `403` if the epoch key is wrong. |
| `POST /v1/requests` | A friend request: `{messages: [{to, payload}]}` (one account's devices, at most 20 payloads; only a Welcome and non-commit messages in a direct message) → `{accepted}`. `400` otherwise; `429` past the daily limits or when a mailbox is full. |
| `GET /v1/mailbox?wait=N` | → `{messages: [{id, payload, receivedAtMs}]}`; waits up to N s (max 30) when empty |
| `POST /v1/mailbox/ack` | `{ids[]}` → `{accepted}`; deletes them |
| `GET /v1/kt/head?since=N` | → `{logKey, head, consistency[]}`: the signed tree head, with a consistency proof from size N |
| `POST /v1/kt/lookup` | `{username?, account?, since}` → the head plus map proofs, with records: for a username, the name and its owner's account; for an account, that account; for both, the name and that account (so a client can tell a rename from a name given away) |
| `POST /v1/kt/username` | `{claim, since}` → like a lookup of the new name. `409` if it's taken or invalid. The claim is signed by one of the account's logged devices. |
| `GET /v1/kt/consistency?from=A&to=B` | → `{proof[]}` between two sizes |
| `GET /v1/kt/entries?start=S&count=C` | → `{entries[]}`, for clients and auditors replaying the log |

The key log's hashes, signed messages and entry encodings are frozen formats,
documented in `crates/kt-log/src/` (`lib.rs`, `entry.rs`, `map.rs`) and re-implemented by `sotto-kt` in
sotto-core.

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
