# Security policy

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting (this repository's
**Security → Report a vulnerability** tab). Do not open public issues for
suspected vulnerabilities. Include reproduction steps and the version or
commit you tested against.

## Scope

notimux, and — while it exists — the minimal fork of
`modelcontextprotocol/go-sdk` that notimux carries (see [FORK.md](FORK.md)).

## Security model (summary)

The load-bearing properties; full detail lives in [ROADMAP.md](ROADMAP.md):

- **Inbound webhooks:** HMAC verified per source before anything is stored;
  a stream rejects deliveries until sender authentication is armed
  (ROADMAP §8). Dedup on `(stream, event_id)`; raw-body size caps;
  unguessable stream IDs; per-IP and per-stream rate limits. The client
  address is the TCP peer. A client-supplied `X-Forwarded-For` is ignored
  unless that peer is in `NOTIMUX_TRUSTED_PROXIES`. Each ingest adapter
  owns its own sender-authentication and abuse model (ROADMAP §8).
- **GitHub freshness (a property of GitHub's scheme, not a notimux
  verifier gap):** the signature covers the body only —
  `X-GitHub-Delivery` and `X-GitHub-Event` are not in the MAC. A
  captured, valid delivery can therefore be replayed indefinitely by
  changing or dropping the delivery id, and relabeled by changing the
  event type. There is no timestamp, so there is no freshness bound
  like Stripe's and Standard Webhooks' five minutes. Dedup on
  `X-GitHub-Delivery` is not replay protection. Forging a *new*
  delivery still requires the stream secret. Consumers that take
  consequential actions should be idempotent on the payload's own
  identity, not on the delivery id.
- **Accounts:** bearer tokens are CSPRNG-generated, stored hashed
  (SHA-256), compared in constant time; registration can be gated with an
  invite code. Revoking a token rejects the next request, ends an open
  push stream it started, and deletes the webhook grants it created.
  Another token on the same account is unaffected.
- **Webhook-out delivery:** `https`-only callbacks; Standard Webhooks HMAC
  signatures with client-supplied per-subscription secrets; a verification
  handshake before delivery activates; SSRF countermeasures at delivery time
  (IP validation against special-purpose ranges, no redirects).
- **RSS feeds (`/feeds/{streamID}.rss`, v0.1):** the unguessable stream ID
  *is* the feed credential — the same URL-as-credential family as webhook
  tokens, so the feed URL should be shared like a password. Feeds render
  envelope facts and recorded transport metadata only; payloads are never
  included, so a leaked feed URL reveals *that* deliveries arrived, never
  *what* they contain. Revocation is `delete_stream` (recreating the
  stream mints a new ID); there is deliberately no per-feed rotation in
  v0.1. `NOTIMUX_FEEDS_ENABLED=false` removes the surface entirely — the
  route is never registered.
- **Event payloads are untrusted data throughout** (per the MCP Events
  spec): they are never parsed by the core, never rendered or executed
  server-side, and consumers treat them as tool-result-grade input.
- **Ingestion credentials at rest:** adapter-owned configs (the HMAC
  secrets upstream providers sign with) are encrypted with AES-256-GCM
  before storage. The key comes from `NOTIMUX_SECRET_KEY` (base64, 32
  bytes) or a key file (default `<db>.key`, auto-generated with 0600
  permissions). These secrets must be recoverable — HMAC verification
  needs the actual bytes — so encryption, not hashing, is the only
  option. **Back up the key file together with the database: a database
  restored without its key cannot decrypt stored stream credentials.**
  Rows written before encryption was enabled are read through unchanged
  and re-seal on their next write. The SaaS path can bind the same
  mechanism to a KMS.
- **Key lifecycle (current, honest):** there is no rotation mechanism
  yet — one key decrypts every ingestion config. `enc1:` blobs predate
  row binding. `enc2:` binds each blob to its row as AES-GCM additional
  authenticated data (the stream id, or the subscription id), and
  legacy `enc1:` blobs re-seal in place on read, so no migration is
  needed. KMS binding is the pre-SaaS plan. A lost key makes stored
  HMAC secrets unrecoverable by design — re-provision each stream's
  credential with `rotate_secret` (or `set_stream_secret` for
  provider-generated secrets), which never needs the old bytes.
- **The core is content-blind by design** (ROADMAP §2), which keeps the
  blast radius of any payload-borne attack small: notimux stores bytes and
  relays them; interpretation happens in consumers.
- **Conformance profile (`NOTIMUX_CONFORMANCE_CONTROLS`, default off):**
  test instances only, never production. When enabled, the server
  registers three `events_conformance_*` fixture tools the official
  SEP-3415 suite probes for: `quota` (read-only — reports the push-stream
  cap), `subscribe_as` (creates a synthetic second tenant's
  subscription, identity-only and deliberately lapsed so the delivery
  engine suspends it — nothing is ever POSTed), and
  `subscription_exists` (read-only registry lookup). `subscribe_as`
  mints only when the caller's account id is listed in
  `NOTIMUX_CONFORMANCE_OPERATORS`; the empty default refuses everyone,
  and that operator path still mints outside the invite code and the
  account ceiling, so the suite can create its second tenant. A
  stranger can still read a minted fixture row. The startup log shows
  the profile's state. A production instance should leave it off.

## Deployment notes

Public instances should terminate TLS in front of notimux (caddy/nginx) and
should not expose the embedded NATS port. Self-hosted instances on private
networks can run plain HTTP to their reverse proxy, but webhook-out delivery
requires `https` callbacks regardless.

Reverse proxies log the request target by default, so a generic stream whose
owner opted into the `?token=` transport (`set_stream_secret` with
`allow_query_token`) puts its token on disk in that access log. Prefer the
`Authorization: Bearer` header form — it is the default, and the query form is
off unless explicitly armed. notimux answers the ingest route with
`Referrer-Policy: no-referrer`, which stops the browser `Referer` leak but
does not scrub proxy access logs.
