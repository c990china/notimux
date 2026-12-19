# Self-hosting notimux

One static binary (or one container): embedded NATS with JetStream,
SQLite metadata, everything else in-process. No external dependencies.

**Platform support.** notimux targets Linux servers, and the shipped
artifact is the Alpine container in `deploy/`. Native Windows is not a
supported server target — WSL and Docker Desktop run the Linux binary.
There is no Windows build in CI or in any release artifact.

## Quickstart

```sh
# from source
go build -o notimux ./cmd/notimux
./notimux serve --addr 127.0.0.1:8080 --base-url https://hooks.example.com

# or with docker
docker compose -f deploy/compose.single.yml up -d
```

Then: register an agent, create a stream, paste the webhook URL +
secret into the provider's settings — see the
[agent guide](agents.md) for the full journey, or drive the same
steps over REST (`POST /v1/agents`, `POST /v1/streams`).

## Configuration (env / flags)

| Env | Flag | Default | Meaning |
| --- | --- | --- | --- |
| `NOTIMUX_ADDR` | `--addr` | `:8080` | HTTP listen address |
| `NOTIMUX_BASE_URL` | `--base-url` | `http://localhost:8080` | externally reachable base; webhook URLs are built from it |
| `NOTIMUX_DB` | `--db` | `notimux.db` | SQLite file |
| `NOTIMUX_SECRET_KEY` | — | — | base64 of 32 bytes; overrides the key file |
| `NOTIMUX_SECRET_KEY_FILE` | `--secret-key-file` | `<env db>.key` | AES-256-GCM key for stored secrets (auto-generated, 0600). The default follows the env DB name, not `--db` — pin it when `--db` moves |
| `NOTIMUX_NATS_URL` | `--nats-url` | embedded | external NATS cluster URL; empty runs one in-process |
| `NOTIMUX_JSDIR` | `--jsdir` | `jetstream` | JetStream storage dir |
| `NOTIMUX_INVITE_CODE` | `--invite-code` | open | gates registration when set |
| `NOTIMUX_RETENTION_DAYS` / `_MAX_MB` | — | 7 / 256 | per-stream retention (age / size) |
| `NOTIMUX_JS_MAX_STORE_MB` | — | 2048 | total JetStream store ceiling |
| `NOTIMUX_MAX_BODY_BYTES` | — | 1 MiB | inbound webhook body cap |
| `NOTIMUX_MAX_STREAMS` | — | 20 | streams per account |
| `NOTIMUX_MAX_ACCOUNTS` | — | unlimited | global account-creation ceiling (store-enforced) |
| `NOTIMUX_MAX_PUSH_STREAMS` | — | 64 | concurrent push streams per account per event type — a runaway guard, not a quota (floor 3) |
| `NOTIMUX_MAX_SUBSCRIPTIONS` | `--max-subscriptions` | 64 | webhook subscriptions per account — a runaway guard; refreshes never refused, 0 = unlimited |
| `NOTIMUX_FEEDS_ENABLED` | `--feeds` | on | per-stream RSS feeds; false removes the surface entirely |
| `NOTIMUX_CONFORMANCE_CONTROLS` | `--conformance-controls` | off | fixture tools for the SEP-3415 conformance suite; test instances only |
| `NOTIMUX_TRUSTED_PROXIES` | `--trusted-proxies` | empty | CIDRs or IPs of reverse proxies allowed to set `X-Forwarded-For`. Empty ignores the header; the limiter then sees the TCP peer |

## TLS

notimux speaks plain HTTP; terminate TLS in front (caddy, nginx,
traefik). Required for anything reachable off-host — bearer tokens,
webhook secrets, and feed URLs all ride the connection. Webhook-out
delivery requires `https` callbacks regardless of your own fronting.

## The key file — back it up with the database

Stored stream credentials (the HMAC secrets providers sign with) are
encrypted with the key file's AES-256-GCM key. **A database restored
without its key cannot decrypt them.** Back up the two together; the
container entrypoint pins both under `/data` for exactly this reason.

Known quirk (issue #7), kept deliberately: `--db` does **not** re-point
the key file — the default stays derived from the env DB name, because
silently moving it would look like a missing key and mint a new one,
stranding the old ciphertext. The flag exists instead: pass
`--secret-key-file` beside your `--db` (or `NOTIMUX_SECRET_KEY_FILE`),
mount the key with the data, and check `key_file` in the startup log —
the resolved path, printed before any secret lands in it.

## Feeds (`/feeds/{stream_id}.rss`)

Per-stream RSS, metadata-only: items say *when* a delivery arrived
and what the transport recorded — never payload content. The
unguessable stream ID is the credential: **share the feed URL like a
password**. Revocation is `delete_stream` (a recreated stream gets a
new ID); there is deliberately no per-feed rotation in v0.1 (tracked
in issue #6 — comment there if you need it). Set
`NOTIMUX_FEEDS_ENABLED=false` to remove the surface entirely.

## Webhook-out notes

Callbacks must be `https` and reachable from the server. Two
deliberate postures:

- **Loopback and private addresses are refused** (IANA
  special-purpose ranges, NAT64 and IPv4-mapped included, validated
  at dial time on every delivery). An agent on the same box as
  notimux should use poll or push, not a localhost callback.
- **Proxy env vars are ignored** for deliveries: honoring
  `HTTP(S)_PROXY` would route the dial around the SSRF validation
  entirely. If you need an intercepting proxy, terminate it at the
  network layer and accept that deliveries to proxied destinations
  fail.

## Backups, restarts, scaling

- **Backup:** copy the SQLite file and the JetStream dir (and the key
  file). That is the whole state.
- **Restarts are boring by design:** SIGTERM exits 0 within the 5s
  graceful window (long-lived SSE streams are closed after it, never
  waited on — clients reconnect with cursor resume). Push clients
  reconnect automatically; pending webhook deliveries redeliver
  (at-least-once, broker-owned retry).
- **Scaling:** the self-host shape is one node. Multi-replica SaaS
  (external NATS + Postgres) is the deferred path in ROADMAP §9,
  behind its pre-SaaS checklist.
- **Lost the key file?** The database survives — accounts, streams,
  tokens are all plaintext columns. What's lost is the *sealed HMAC
  secrets* upstream providers sign with. Recovery: re-provision every
  stream's credential (`rotate_secret` for notimux-generated secrets,
  `set_stream_secret` for provider-generated ones — neither needs the
  old bytes). Then back up the new key with the database.

## Going public on a VPS (pre-flight)

For a friends-only, invite-gated instance reachable from the
internet:

1. **Set a strong, unique `NOTIMUX_INVITE_CODE`** — this is the real
   gate. Rotate it if it leaks. The per-IP registration limit
   (0.2 req/s, burst 3) is process-local; don't rely on it as the
   primary defense. A client-supplied `X-Forwarded-For` is ignored
   unless the immediate peer is in `NOTIMUX_TRUSTED_PROXIES`. Without
   that, every client behind the proxy shares the proxy's bucket
   (three signups lock registration for everyone). The trusted
   address is the one notimux sees, often a Docker bridge gateway
   (`172.17.0.1`), not `127.0.0.1`. The list is those proxies, not
   the world. notimux reads `X-Forwarded-For` only — a proxy that
   sets only `X-Real-IP` still looks like one shared bucket.
2. **Set `NOTIMUX_MAX_ACCOUNTS`** (e.g. 20 for a friends group) as a
   global ceiling — belt-and-suspenders so even a leaked invite code
   can't mint unbounded accounts. Store-enforced, not rate-limited.
3. **Run behind Caddy/nginx with TLS** — notimux speaks plain HTTP;
   terminate TLS in front. Only expose the HTTP port. (The embedded
   NATS is `DontListen: true` — no TCP port exists at all, so there's
   nothing to firewall; the caution about publishing 4222 applies to
   the external-NATS SaaS shape only.)
4. **Pin the key beside the data**: pass `--secret-key-file` next to
   your `--db` (the deploy image's entrypoint already pins both under
   `/data`) or set `NOTIMUX_SECRET_KEY_FILE`. The startup log shows
   `key_file` — verify that path before handing out invite codes.
5. **Back up both files together** (DB + key) and test a restore
   before you depend on it.
6. **Set `NOTIMUX_FEEDS_ENABLED=false`** unless you specifically want
   the RSS surface. Feed URLs are bearer credentials — if you enable
   them, tell users to treat the URL like a password.
7. **Confirm `NOTIMUX_CONFORMANCE_CONTROLS` is unset** — the startup
   log shows its state; verify it's off.
8. **Tell friends** to treat their bearer token and any feed URL as
   secrets, and to keep the invite code out-of-band.
9. **Monitor disk** — the JetStream store is bounded by
   `NOTIMUX_JS_MAX_STORE_MB` (default 2 GiB) and per-stream retention
   (7 days / 256 MiB by default), so it shouldn't grow unbounded, but
   watch the volume anyway.
