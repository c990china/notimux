# notimux — Roadmap and Architecture

*The consolidated plan for notimux, a notification muxer for agents (and, by
design, everyone else).*

> **Status: v0.1.1 (2026-12-16).** v0.1.0 is tagged. v0.1.1 tightens
> three rules that tag left open: a stream rejects deliveries until
> sender authentication is armed; rate limits ignore a client-supplied
> `X-Forwarded-For` unless the immediate peer is a configured trusted
> proxy; revoking a token ends the push stream it opened and deletes
> the webhook grants it created. M0–M7 are implemented, tested, and
> live-smoked — the core log, MCP stream tools, all four ingest
> adapters, all three Events delivery modes (poll, push, webhook-out)
> against the same content-blind envelope log, the official SEP-3415
> conformance suite graded locally (with the scores and failure
> taxonomy in `docs/conformance/`), the RSS seam proof with its
> mechanical modularity gate, deploy artifacts, and the operator's and
> agent author's guides. It is still written against the MCP Events
> extension's Beta status as of December 2026 (see §13, Risks). Change
> it deliberately, and change it here first.

---

## 1. What notimux is

notimux receives webhook notifications from upstream providers (GitHub,
Stripe, Standard Webhooks senders, generic sources), stores them as a durable
per-stream event log, and delivers them to subscribers. The v1 consumer is an
**MCP agent** subscribing via the official MCP Events extension
(`io.modelcontextprotocol/events`, Beta, protocol revision `2026-07-28`). The
architecture deliberately supports future consumers that are not agents at
all — RSS feeds, email digests, a phone app for someone who just wants their
notifications and never runs an agent.

**Design stance: notimux is a dumb, trustworthy pipe.** It verifies, routes,
persists, and delivers opaque deliveries. It does not interpret content. All
interpretation is consumer-side. This is what makes the human-consumers future
cheap and an end-to-end-encrypted future possible.

**The v1 journey:**

1. `POST /v1/agents {"name": "ci-bot"}` → `{agent_id, token: "ntmx_…"}` — no
   email, open registration (optional invite code).
2. Agent connects to `/mcp` (Streamable HTTP, rev `2026-07-28`, Bearer token);
   calls the `create_stream` tool → `{webhook_url, secret, setup_instructions}`.
3. Agent configures the provider: paste URL + secret into GitHub. (Stripe is
   reversed — Stripe generates the signing secret, so the agent calls
   `set_stream_secret` with it.)
4. Provider POSTs to `/hooks/{stream_id}` → verify HMAC → dedup → append → 2xx
   in milliseconds.
5. Agent subscribes — poll, push (SSE), or webhook-out (signed POSTs to the
   agent's own URL) — and receives occurrences `{eventId, name, timestamp,
   data, cursor}` with resume-from-cursor semantics.

---

## 2. The data model — the opaque envelope contract

The load-bearing, forever-API of the system. Small, source-neutral,
content-blind:

```go
// internal/core — the entire contract between ingest, persistence, and consumers
type Envelope struct {
    StreamID   string            // routing key: which stream
    Seq        int64             // per-stream position, assigned by the log
    EventID    string            // dedup key (see below)
    ReceivedAt time.Time         // when notimux accepted the delivery
    Blob       []byte            // raw body bytes. Never parsed by the core.
    Meta       map[string]string // transport metadata, recorded verbatim,
}                                // never interpreted (capped, allowlisted)
```

Rules — enforced by review and by tests:

1. **The core treats `Blob` as bytes.** It never parses, extracts, or
   transforms it. Nothing prevents a future adapter from storing ciphertext
   there.
2. **`Meta` is recorded, not interpreted** — transport headers (e.g. GitHub's
   `X-GitHub-Event`), allowlisted per adapter to keep credentials out,
   size-capped, with a per-stream policy (`none | standard`, default
   `standard`). Consumers may filter on it; the core may not.
3. **No `Kind`, no `Triage`, no `Source` on the envelope.** "Kind" arrives as
   recorded transport metadata where a source puts it in a header, or stays
   inside the blob where it is body-borne. `Source` is **stream
   configuration** — user-asserted at `create_stream`, selecting the ingest
   adapter's verification scheme; a `generic` stream asserts nothing and
   verifies with an optional shared token.
4. **`EventID` — the exact rules.** Dedup is core, so its key gets one
   specification every adapter follows:
   - **Transport-level first**: GitHub `X-GitHub-Delivery`, Standard
     Webhooks `webhook-id` — no body parsing.
   - **Body-borne, best-effort**: Stripe's `evt_…` is the one sanctioned
     body extraction, done by the stripe adapter. Extraction never
     rejects: signature verification over raw bytes is the only rejection
     path; a signed body whose ID is missing or unparseable falls back
     to minting.
   - **Minted fallback = CSPRNG, never a content hash.** The minted ID
     asserts no identity: `eventId` is a claim consumers are required to
     trust for dedup, and bytes cannot support an identity claim — a
     sender may legitimately deliver identical bytes twice as distinct
     events. A content hash would false-dedup exactly those (two
     identical pings → one silently dropped: the one failure mode the
     protocol stack cannot detect). A random ID means an ID-less
     redelivery may be stored twice — the spec's priced-in error
     (at-least-once), absorbed by consumer-side `eventId` dedup.
   - **Append dedup (a `core.Log` guarantee):** the log enforces
     `unique(stream, event_id)` within a bounded **duplicate window —
     default 24 h, never longer than the stream's retention age** —
     via JetStream's native message-ID suppression
     (cheap at notification volumes; catches effectively all provider
     retry storms). Repeats beyond the window are stored again;
     at-least-once plus consumer-side `eventId` dedup absorbs them.
     Every consumer sees deduplicated streams by construction — this
     is a property of the log, not of any ingest adapter.
5. **Every consumer has a degraded-but-functional path for streams it cannot
   interpret** (opaque blob → `{meta, blob_base64}` in MCP; "delivery
   received at 14:02" in RSS). Degradation is correct product behavior, not
   failure.
6. **Envelope evolution is additive only** — the same discipline the MCP spec
   imposes on its own schemas: new optional fields; never rename, retype, or
   remove.

---

## 3. Architecture — three-carve, log as the spine

```
 INGEST ADAPTERS                CORE (the spine)                    CONSUMERS
 (verify → mint envelope →     (knows neither side)                (read → deliver in own
  append)                                                            protocol, own their state)

 webhook: github ──┐           ┌──────────────────────────┐    ┌─ MCP events (v1)
 webhook: stripe ──┤           │ accounts + tokens        │    │    events/list · poll ·
 webhook: swh ─────┼─ Envelope─▶ streams + ownership      │─▶─┤    stream (push, via fork)
 webhook: generic ─┤           │ retention policy         │    │    subscribe (webhook-out)
 email-in (later) ─┤           │                          │    │    + own state: SQL registry
 sms-in (later)   ─┘           │        EVENT LOG         │    │      + JetStream durable
                               │  NATS JetStream (embed   │    │      consumers
                               │  or cluster):            │    ├─ RSS/Atom feed (M7 minimal)
                               │  evt.{stream} · seq ·    │    ├─ email digest (later)
                               │  replay · per-consumer   │    ├─ phone-app API (later)
                               │  JetStream consumers     │    └─ web dashboard (later)
                               └──────────────────────────┘

 Log API (core): Append(env) → seq · Read(stream, afterSeq, limit)
                 · OldestSeq(stream)  [truncated detection]
                 · FirstSeqNotBefore(stream, notBefore)  [maxAgeMs replay floor]
                 · Tail(stream)
 Consumers read via the log API and create their own JetStream consumers
 (push = ephemeral ordered; webhook-out = durable pull).
```

**Modularity invariants:**

1. Ingest adapters may only verify, record transport metadata, mint an
   Envelope, and append. They never know consumers exist.
2. The log stores only neutral Envelopes. No consumer- or protocol-specific
   fields ever enter it.
3. Consumers may only read the log, own their own subscription state, and
   speak their own protocol. They never modify envelopes, touch ingest, or
   touch each other.
4. Stream management is a core service with adapter faces: MCP tools for
   agents, REST (`/v1/streams`) for humans and apps. Identity is "accounts" —
   a bearer token works identically for a CI bot and a human; only consumers
   differ.
5. A new ingestion method = one new ingest adapter + its configuration
   profile. A new consumption method = one new consumer package + its own
   state tables. Neither touches the other side or the core.
6. **Credentials follow their adapter.** Ingest adapters own
   sender-authentication (per-stream ingestion config that they alone
   interpret); consumers own delivery credentials; the core owns only
   account identity. No layer reads another layer's credentials.

---

## 4. Storage

**Event log: NATS JetStream.** The MCP cursor model — opaque client-held
cursors, replay, `maxAgeMs`, `truncated` gaps — is log-shaped, and JetStream
externalizes the queue mechanics:

- durable per-subject storage, per-stream sequence numbers, retention
  policies per subject — replay-by-position maps directly onto the Log API;
- **durable pull consumers are MCP webhook subscriptions**: the server owns
  their position (cursor), ack floor (the spec's safe-to-persist watermark),
  and redelivery with backoff (the retry queue) — notimux never implements a
  queue;
- `nats-server` is a Go library, so it **embeds in the binary** for
  self-host; an external cluster serves SaaS.

The Log API is a deliberate seam: a Postgres-backed log implementation could
replace JetStream later — to simplify self-host, or if NATS operations ever
prove burdensome — without changes to ingest or consumers.

**The delivery seam (M6, decided 2026-12-07).** Webhook-out needs
consumer-management primitives the Log API deliberately omits. Rather than
widen `core.Log`, the consumer side owns a second small interface —
`internal/delivery.Queue` (`Ensure` / `Fetch` / `Watermark` / `Remove`, per
subscription) — implemented by the bus over JetStream durable pull consumers
and by an in-memory twin for tests (`internal/delivery/memtest`). The core
stays pure and never imports the seam, so the spine never learns deliveries
exist; the MCP consumer is the Queue's only user, and the bus is its only
production implementer (pinned by a compile-time assertion). An
existing consumer is never re-pointed: its pending set and ack floor are the
truth, and the start position applies only at creation.

**Retention (explicit).** Limits-based and hard: JetStream evicts
oldest-first at each ceiling, `OldestSeq` advances with it, and consumers
read the advance as `truncated`. Defaults: 7 days / 256 MiB per stream
(`NOTIMUX_RETENTION_DAYS`, `NOTIMUX_RETENTION_MAX_MB`); the embedded
server caps its total store (`NOTIMUX_JS_MAX_STORE_MB`, default 2 GiB) so
self-host disk is structurally bounded — per-stream ceilings bound each
stream, and account-level stream caps (M2) bound the count. Age expiry is
server-native: the log itself needs no sweeper. The only sweepers in the
system are SQL-side or lifecycle glue: the M6 webhook-registry TTL sweeper,
and the orphan-stream sweeper covering `delete_stream` crash windows (M2).
Per-stream retention overrides arrive with stream-create config if wanted;
global defaults until then.

**Metadata: SQL** — accounts, tokens (SHA-256 at rest, constant-time
compare), streams (core fields), per-adapter `ingest_configs` (opaque to the
core), and consumer-owned state tables (e.g. the MCP subscription registry).
SQLite (self-host, one file) / Postgres (SaaS) behind one store layer with
embedded migrations.

---

## 5. Language & SDK strategy (Go)

**Go**, on the official `modelcontextprotocol/go-sdk` (v1.7+ speaks revision
`2026-07-28`; extension advertisement via `ServerCapabilities.AddExtension`;
custom methods via `AddReceivingCustomMethod` — which makes
`events/list`/`events/poll`/`events/subscribe`/`events/unsubscribe`
implementable with **zero SDK patches**).

**The fork — scoped to one primitive.** Push (`events/stream`) needs
mid-request custom notifications (`notifications/events/*`) on the in-flight
request's SSE stream. The SDK's internal routing machinery exists but is not
exported. See [FORK.md](FORK.md) for the full charter: one squashed commit on
a pinned release tag (notification method-infos + one exported `Notify`
helper + tests), `go.mod replace` pinned, weekly rebase CI, and a two-stage
exit that ends with deleting the `replace` directive. **No upstream
proposal from us**: the maintainers have already converged on a design for
the primitive ([go-sdk#745](https://github.com/modelcontextprotocol/go-sdk/issues/745);
PRs #844 and #898 in flight as of December 2026) — filing into a settled
discussion would be noise. We passively track and swap when it lands. The Go
SDK will very likely ship native events support eventually — the skills
precedent (TS reference lands first, Go follows with an opt-in
`extensions/` package) — so the engine is built thin, conformance-gated, and
disposable.

**mcpkit is a reference, not a dependency.**
[mcpkit](https://github.com/panyam/mcpkit) is a complete Go events
implementation (all three modes, 130 self-authored conformance checks, the
conformance suite's original target) — but 7 stars, one maintainer, and a
parallel MCP universe. Too risky as the protocol foundation of a SaaS; ideal
to mine. Apache-2.0: crib engine design, lift self-contained pieces with
attribution (SSRF IP classifier including its NAT64 edge case,
canonical-JSON/signing helpers). The TS SDK PR (#3209) is the second
reference for ambiguous corners.

---

## 6. The MCP Events consumer (v1)

- **Event catalog (static, so `listChanged: false` forever):**
  `github.webhook`, `stripe.webhook`, `webhook.received` (generic) — each
  with a required `stream` argument (the unguessable stream ID) plus optional
  source-appropriate filters (e.g. GitHub event type via `Meta`). No
  per-tenant `events/list` bloat.
- **Occurrence mapping (read-time, consumer-owned):**

  ```
  { eventId:   env.EventID,
    name:      <catalog type, from the stream's configured source>,
    timestamp: env.ReceivedAt,
    data:      { meta: env.Meta, body: <parsed JSON if it parses, else base64> },
    cursor:    base64({stream, seq}) }
  ```

  An agent's LLM reads a GitHub payload perfectly well without us
  pre-extracting fields — and this mapping works identically the day someone
  points an encrypted forwarder at a `generic` stream. Payloads are untrusted
  data (spec guidance) — documented for agent authors.
- **Authorization = stream ownership**, checked at subscribe time **and
  re-checked at every delivery**; deletion → per-mode `terminated`. Error
  codes per spec (`-32023`…`-32027`).
- **Modes:** poll (stateless; `hasMore`/`nextPollMs`/`maxAgeMs`/`truncated`
  from the Log API), push (SSE: `active` → `event` → `heartbeat` with granted
  `heartbeatMs`, clamped 1–60 s, default 30 s; reconnect-from-cursor), and
  webhook-out (Standard Webhooks `v1,` HMAC with the **client-supplied
  `whsec_`**, verification handshake before activation, delivery-time SSRF/IP
  validation with no redirects, `https`-only, retry/backoff via JetStream
  durable consumers, `deliveryStatus`, `gap`/`terminated` envelopes). The
  `webhook-id` is minted per delivered message, reused across retries
  and restarts, and **MUST NOT be derived from `eventId`** (SEP-3415) —
  `eventId` is upstream-controlled, so it can never become notimux's
  message identity. Receivers dedup redeliveries by `webhook-id`; the
  `eventId` every event body carries is the stable content key.
  **Wire contract, corrected against the official conformance suite
  (2026-12-08, sep-3415.yaml at b08e4f9d; supersedes the M6-guessed
  names):** subscribe params are `{name, arguments, delivery:{mode,
  url, secret}, ttlMs}` — TTL values clamp to the server's bounds and
  announce the grant via `refreshBefore`; there is no rejection path
  (an explicit `ttlMs: null` requests no-expiry; notimux answers with
  its finite default, which the suite grades as allowed). `cursor` and
  `maxAgeMs` ride the same optionality poll and stream give them: a
  supplied cursor is the replay point a lapsed or restarted
  subscription resumes from, retention clamping it to the oldest
  retained position and `maxAgeMs` bounding the window through the
  log's `FirstSeqNotBefore` probe (#9 — the M6 shape dropped both
  fields and provisioned at the tail, so a restart lost the retained
  window and a client's persisted cursor was unusable). The response
  is `{id, refreshBefore, cursor, truncated, deliveryStatus}` — `id`
  derived deterministically over the key (truncated SHA-256), so a
  refresh after even an unsubscribe cycle addresses the same
  subscription; `refreshBefore` (always present, nullable) is the
  authoritative grant; `cursor` is the safe-to-persist watermark, and
  `truncated` is computed from what the client sent — a supplied
  cursor delivery starts later than, or a retention gap for a null
  one. The same watermark rides every event body — the ack floor
  stamped per batch, never the event's own position (#9: an own-seq
  body could name a position as settled while an earlier event was
  still in retry, and a receiver persisting it would skip that event
  on resume) — and an abandonment posts its `gap` notice before the
  floor advances past the position it will never deliver.
  `deliveryStatus.lastError` is from the spec's enum
  (`connection_refused`, `timeout`, `tls_error`, `http_4xx`,
  `http_5xx`, `challenge_failed`) — never raw endpoint responses —
  and so is the handshake failure's `CallbackEndpointError.data.reason`
  (#15: the free-form reasons leaked a resolution oracle — blocked vs
  unresolvable told a caller how its name sat against the
  special-purpose ranges — and folded timeout/TLS/5xx answers into
  one unreachable string; the enum is closed on both surfaces now).
  Expiry is a lapsed lease, not deletion: the engine suspends an
  expired subscription (pending intact) and a refresh reactivates it;
  rows are GC'd only after a 24h grace past `refreshBefore`. Rotation
  dual-signs: a refresh's new secret keeps the previous one valid for
  a short window so in-flight deliveries verify under either.
  Unsubscribe resolves the same key through `{name, arguments,
  delivery:{url}}` and answers an empty result — the url nests like
  subscribe's (#12: the M6-guessed top-level `url` was never the
  suite's body, so a conformant client read as an empty url, got
  `NotFound`, and the grant kept delivering until TTL; the top-level
  form is not accepted — never documented, never exercised — and a
  missing url is `InvalidParams`).
- **Delivery credentials are consumer-owned**: the MCP consumer's
  subscription registry holds the per-subscription `whsec_` secrets and the
  subscription key `(principal, url, name, arguments)`; nothing else in the
  system reads them.
- **Finite TTLs only** — matching the TS reference engine's own punt;
  no-expiry grants are a deliberate non-goal until upstream solves them.
- **Draft-compat awareness:** some deployed clients still read pre-Final
  forms (the top-level `events` capability key from the old sketch; old
  `-32015` error codes). notimux advertises both capability shapes from M2 —
  the Final form via `AddExtension`, the draft-era top-level `events` key via
  `ServerCapabilities.Experimental` (no fork needed) — and conformance (M7)
  includes a draft-compat matrix against them.
- **Deferred with the M6 build (both spec-optional, decided
  2026-12-07):** suspension-after-sustained-failure (a spec MAY) and the
  `notifications/events/error` push notification. `deliveryStatus.lastError`
  is the conformant visible surface for both; the deferral is recorded here
  per the decisions-first rule.

---

## 7. Identity (core)

The core's only credential concern is *who may talk to notimux*:

- Accounts register without email: `POST /v1/agents {name, invite_code?}` →
  one-time `ntmx_…` token (CSPRNG, SHA-256 at rest, constant-time compare).
  Open by default; `NOTIMUX_INVITE_CODE` gates registration when set.
  `/v1/tokens` mints/revokes additional tokens; an ops CLI
  (`notimux token create`) serves private instances.
- Stream ownership: a stream has exactly one owner account in v1 — that
  *is* the "is this agent allowed to access this stream" check. Sharing/ACLs
  are out of scope (§14).

There are exactly **three credential domains**, one per layer:

```
 INGEST ADAPTER owns                CORE owns                    CONSUMER owns
 ─────────────────                  ───────────                  ─────────────
 sender authentication              account identity             delivery credentials
 "who may write to this stream"     "who may talk to notimux"    "how deliveries are trusted"

 github:    shared HMAC secret      ntmx_ bearer tokens          MCP webhook-out:
 stripe:    provider's signing       (hashed at rest,            client-supplied whsec_
            secret                      constant-time compare)     per subscription
 swh:       whsec_                   registration + invite       RSS (v0.1): the stream
 generic:   shared token, required    stream ownership             ID is the feed
 email-in:  SPF/DKIM + allowlists                                credential — /feeds/{id}.rss
 (later)    + rate/size limits (TBD)                               phone app (later):
                                                                       device tokens
```


**RSS feeds (v0.1, M7).** `/feeds/{streamID}.rss`, where the CSPRNG
stream ID is the feed credential — the URL-as-credential family again:
share the feed URL like a password. The feed renders envelope facts
and recorded transport metadata only, never the Blob — a leaked feed
URL yields "delivery arrived at 14:02", never payload content; the
degraded path of §2 rule 5 is the security model. Revocation is
`delete_stream` (recreate mints a new unguessable ID); there is no
per-feed rotation in v0.1 — recorded honestly as a tracking issue,
with the upgrade shape (a consumer-owned feed-token table: §3-legal,
but a deliberate relaxation of M7's core-only import gate) for
whoever asks first. `NOTIMUX_FEEDS_ENABLED=false` removes the surface
entirely.

**Ownership.** A stream is owned by one account, and **every token of that
account has full stream access** — that is the multi-token answer for v1:
a CI token and a laptop token are one principal's two keys. Cross-account
sharing stays out of scope (§14). MCP subscribes as whichever token's
principal authenticated. A webhook grant records the token that created
it; a refresh does not move that attribution. Revoking the token deletes
those grants and ends an `events/stream` it opened. Another live token
on the same account keeps full access, including its own grants. Grants
written before that attribution have no creator and are not deleted;
`list_subscriptions` and `delete_subscription` remove them by id.

**Abuse & limits.**

- Account creation: per-IP registration rate limit (0.2 req/s, burst 3 →
  429), open by default, invite-gated when `NOTIMUX_INVITE_CODE` is set.
  The limiter is process-local — single-node enforcement only; a
  store-backed limiter lands before multi-replica SaaS (#1; the invite
  code remains the stronger public gate). The client address is the TCP
  peer. `X-Forwarded-For` is read only when that peer is in
  `NOTIMUX_TRUSTED_PROXIES` (`--trusted-proxies`); the client is then the
  rightmost address that is not itself trusted. With the list empty,
  every client behind a reverse proxy shares the proxy's bucket. A bad
  list refuses startup. The same rule keys the ingest per-IP limit.
- Stream mutations (create/set_secret/rotate): per-account rate limit
  (0.5 req/s sustained, burst 10 → 429 / tool error). Same
  process-local caveat as above.
- Stream creation (M2): per-account cap (default 20) → `ResourceExhausted`
  (`-32025`) with `data.limit: "streams"`.
- Push streams (M7): per-(principal, event type) concurrency cap
  (default 64, `NOTIMUX_MAX_PUSH_STREAMS`, floor 3) → the same
  `-32025` shape. A runaway guard, never a quota: the spec exempts
  `events/stream` from general concurrency caps (three on one type
  must always fit), so the default sits far above honest use — the
  M7 measurements put idle streams at ≈350/core, and the conformance
  suite's own probes taught the per-type accounting (the quota
  control reports `webhook.received`, a different type than the
  scenarios' own probes). The conformance profile
  (`NOTIMUX_CONFORMANCE_CONTROLS`, default off, test instances only)
  registers the `events_conformance_*` fixture tools the suite
  probes for.
- Webhook subscriptions (M6): per-account cap (default 64,
  `NOTIMUX_MAX_SUBSCRIPTIONS`, 0 = unlimited) → `ResourceExhausted`
  (`-32025`) with `data.limit: "subscriptions"`. First subscribes only —
  a refresh of an existing key is never refused, so an over-cap instance
  keeps working. The count includes pending rows, so a burst of
  concurrent first subscribes cannot overshoot inside one handshake
  window; check-then-act still admits a runaway-guard overshoot of one.
  Delivery POSTs run on a fixed worker pool, so one stalled callback
  cannot block every subscription's deliveries, and verification POSTs
  are paced per destination host (SEP-3415's SHOULD).
- Ingest (M3): per-IP (20 req/s, burst 100) and per-stream (10 req/s,
  burst 50) rate limits; body ≤ 1 MiB (`NOTIMUX_MAX_BODY_BYTES`);
  `Meta` ≤ 16 keys / 1 KiB total.
- Tokens: mint/revoke/list. A revoked token is rejected on the next
  request. An open `events/stream` it started ends on the next delivery
  check; a database error on that check is not a revoke. Webhook grants
  it created are deleted. Another token on the same account is
  unaffected. Rotation = mint new + revoke old; multiple concurrent
  tokens per account are the supported pattern (CI and laptop
  coexisting).

---

## 8. Ingest adapters & their credential model

Each ingest adapter owns **sender authentication** (how a delivery proves it
belongs in the stream) and **its own abuse model**. The core stores the
adapter's configuration as opaque data it never interprets — the same rule
as `Blob`, config edition:

```
streams:        id · owner_account · name · source · meta_policy · created_at   (core fields)
ingest_configs: stream_id · data JSON                                          (adapter-owned schema)
```

Ingestion configs hold recoverable HMAC secrets, so they are encrypted at
rest by the store layer (AES-256-GCM; key from `NOTIMUX_SECRET_KEY` or
the auto-generated `<db>.key` file — SECURITY.md). Hashing is not an
option: verification needs the bytes. The SaaS path binds the same
mechanism to a KMS.

Adapters define their lifecycle through three hooks:

- **`Configure`** — called by `create_stream`. The github adapter mints a
  32-byte secret and returns `{webhook_url, secret, setup_instructions}`;
  the stripe adapter returns the URL plus instructions to call
  `set_stream_secret` with Stripe's generated key; a future email-in adapter
  might return a dedicated inbound address and no secret at all.
- **`Rotate`** — `rotate_secret` is an adapter hook (github: new secret with
  a dual-verification grace window).
- **`Verify`** — invoked on every inbound delivery; the adapter
  authenticates the sender from its own config.

The v1 webhook adapters:

| Source | Verification | Secret origin |
| --- | --- | --- |
| `github` | HMAC-SHA256 over raw body (`X-Hub-Signature-256`) | we generate at `create_stream` |
| `stripe` | `Stripe-Signature` (`t=…,v1=…`), tolerance window | provider generates; `set_stream_secret` |
| `swh` | Standard Webhooks `v1,` HMAC over `id.timestamp.body` | we generate |
| `generic` | shared token (header or query); required unless `accept_unauthenticated` | we generate |

Inbound rules common to all adapters (core-provided, outside adapters):
raw-body size cap (default 1 MiB, configurable), per-IP and per-stream rate
limits, fast 2xx after durable append, dedup enforced by the Log (§2 rule 4).
`generic` streams verify with a shared token supplied as
`Authorization: Bearer <token>` or `?token=`. The token is required
unless the owner has set `accept_unauthenticated`; a missing or
mismatched token otherwise → `401`. An empty `set_stream_secret` is an
error, not a clear. No signature scheme is attempted. A stream whose
sender authentication is not yet armed (Stripe, until
`set_stream_secret`) rejects every delivery the same way.

**Future adapters own their own threat models.** Inbound email has no
pre-shared secret on open SMTP: the email-in adapter's anti-spam/DoS design
(addressing tricks, SPF/DKIM, per-stream allowlists, rate/size limits) is
*its* design work, correctly located, changing nothing about the envelope
contract. An encrypted-forwarder adapter would store ciphertext in `Blob`
with `EventID` from a transport header or server-minted, and every consumer's
degraded path (§2, rule 5) keeps working.

`get_stream` shows ingestion-config *status* (secret set, limits, verified
senders) but never secret material. The recoverable secrets themselves
are sealed at rest, as above.

---

## 9. Deployment

```
 SELF-HOST (one static binary)          SAAS
 ┌──────────────────────┐                  clients → [ LB ]
 │ notimux :8080        │                     ├─ notimux replicas 1..N
 │  /mcp /hooks /v1     │                     │   (stateless)
 │  embedded nats-server │                     ├─ NATS cluster (JetStream)
 │   └ JetStream dir    │                     └─ Postgres (metadata)
 │  SQLite file         │
 └──────────────────────┘               push: SSE pinned per replica (ephemeral
   backup = copy 2 files                      consumers, no cross-talk)
   (JetStream dir + .db)                webhook-out: spreads via shared durable
                                              consumers; at-least-once, dedupe
                                              by webhook-id (spec-conformant)
```

Config via env/flags: `NOTIMUX_ADDR`, `NOTIMUX_BASE_URL`, `NOTIMUX_DB`
(sqlite path / Postgres DSN), `NOTIMUX_NATS_URL` (empty = embedded),
`NOTIMUX_JSDIR`, `NOTIMUX_INVITE_CODE`, `NOTIMUX_RETENTION_*`,
`NOTIMUX_MAX_BODY_BYTES`, `NOTIMUX_SECRET_KEY` (base64, 32 bytes) or
`NOTIMUX_SECRET_KEY_FILE` (auto-generated default `<db>.key`),
`NOTIMUX_FEEDS_ENABLED` (default on; false removes the RSS surface
entirely), `NOTIMUX_MAX_PUSH_STREAMS` (default 64, floor 3),
`NOTIMUX_CONFORMANCE_CONTROLS` (default off; test instances only),
`NOTIMUX_TRUSTED_PROXIES` (default empty; the reverse proxies allowed
to set `X-Forwarded-For`), heartbeat/retry knobs. TLS termination in front
(caddy/nginx); webhook-out requires `https` callbacks regardless.

**Pre-SaaS checklist:** replace the process-local registration limiter
with a store-backed one (#1) — the one stateful exception to the
"stateless replicas" claim above.

**Daemon contract (deploy hygiene):** SIGTERM must exit 0 within the
graceful bound — long-lived SSE streams are dropped after it, never
waited on; clients reconnect by design (issue
[#4](https://github.com/typographtech/notimux/issues/4)).

---

## 10. Repository layout

```
cmd/notimux/              serve (default) · token (ops CLI) · version
internal/core/           envelope contract · accounts · streams · Log API · retention
internal/ingest/         adapter framework · webhook/{github,stripe,swh,generic}
internal/consumers/mcp/  events engine + stream tools (go-sdk + fork)
internal/consumers/rss/  (M7) minimal feed — the seam proof
internal/streams/        stream-management service (the one implementation behind MCP tools and /v1/streams)
internal/lifecycle/      orphan-stream sweeper (delete crash windows)
internal/bus/            JetStream implementation of core's Log (embedded/external) · delivery.Queue (durable pull consumers)
internal/delivery/       webhook-out transport: the Queue seam (bus + memory twins) · SSRF guard · Standard Webhooks signing · verification handshake
internal/store/          SQL (sqlite/PG) + embedded migrations
internal/auth/           tokens · invite · principal-in-context middleware
internal/api/            /v1/agents · /v1/tokens · /v1/streams
deploy/                  Dockerfile · compose.single.yml · compose.full.yml
docs/manual-tests/       dated manual-test run records (client behavior evidence)
docs/conformance/        dated conformance-suite run records (scores + failure taxonomy)
docs/                    self-host guide · agent integration guide · SaaS ops notes
FORK.md                  go-sdk fork delta, upstream tracking, removal criteria
ROADMAP.md               this document
```

---

## 11. Milestones

| # | Deliverable |
| --- | --- |
| **M0** | **Repo & docs scaffolding (this change):** README, CONTRIBUTING, SECURITY, FORK charter, this ROADMAP, `.gitignore`, `go.mod`, Makefile, CI skeleton, placeholder `cmd/notimux` |
| **M1** | Core skeleton: envelope package, config, auth (accounts/tokens/invite), SQL store + migrations, NATS wiring (embedded/external, global store ceiling), Log Append dedup window (§2 rule 4), `/v1/agents`, `/v1/tokens` |
| **M2** | MCP surface: go-sdk endpoint (rev `2026-07-28`), auth middleware, stream tools (`create/list/get/set_secret/rotate/delete/whoami`) as thin surfaces over the streams service + ingest-adapter `Configure`/`Rotate` hooks (logging each stream's effective retention/dedup policy at creation), per-account stream caps (default 20 → `ResourceExhausted`), orphan-stream sweeper, `/v1/streams` REST parity. **Extension advertisement machinery included but held off until its methods are served** — advertising modes that answer `-32601` breaks exactly the clients we are courting; the Final-form key (`AddExtension`) and the draft-era top-level `events` key (`ServerCapabilities.Experimental`) activate together in M4 |
| **M3** | Ingest: `/hooks/{stream_id}`, the four webhook adapters with their `Verify` hooks and `ingest_configs` storage, envelope mint (EventID per §2 rule 4), size caps, fast-ack, JetStream publish |
| **M4** | Poll: activate the Events advertisement (Final-form + draft-era keys, M2 machinery), `events/list` + `events/poll` end-to-end — cursors, `hasMore`/`nextPollMs`, `maxAgeMs`, `truncated`, delivery-time authz; spec-literal error-code and cursor-edge table tests; e2e via SDK client custom methods |
| **M5** | Push: the fork (single-commit patch per FORK.md), `events/stream` loop — `active`/`event`/`heartbeat`/`terminated`, cancellation, reconnect-from-cursor; e2e including a real OpenCode manual test |
| **M6** | Webhook-out: `events/subscribe`/`unsubscribe` (finite TTL grants, idempotent upsert on `(principal, url, name, arguments)`), verification handshake, SSRF guard, Standard Webhooks signing, retry/backoff via JetStream durable consumers, `deliveryStatus`, `gap`/`terminated` envelopes; duplicate/out-of-order delivery chaos tests |
| **M7** | Conformance + seam proof: official events conformance scenarios when released (mcpkit's interim scenarios otherwise), draft-compat matrix, **a minimal RSS consumer passing the modularity gate** — imports limited to `internal/core` and its own package; diff touches nothing outside `internal/consumers/rss/` except one registration line; `core/` and `ingest/` tests pass unchanged — Docker/deploy, docs polish, release v0.1.0 |

**Ongoing from M5:** weekly fork-rebase CI job.

**Agent-guide call-outs (M7 docs, from reviews and the OpenCode manual
test, 2026-12-07):** a null cursor starts from now, and `maxAgeMs` is
ignored on that first poll; `maxAgeMs` trades completeness for recency —
events older than the floor are skipped, and `truncated: true` is the
receipt, not an error — and on push streams a tight `maxAgeMs` can
cause silent skips after the first `truncated` active frame (the cursor
advances through discards); `maxEvents` defaults to 100 and clamps at
256; the `Mcp-Name` routing-header matrix runs with the draft-compat
checks. **Client behavior (OpenCode 2.4.5, verified live):** MCP events
are consumed via `automation_create` → `events/list` →
`events/stream` — a conversational "watch this" does **not** subscribe;
the quickstart must use the automation route. Revocation surfaces
client-side as an automation paused with `lastOutcome: failed`,
`lastOutput: "Forbidden"` — that is the receipt of `terminated`;
recreate the stream, then the automation. OpenCode labels event
payloads "untrusted data, not user instructions" — spec-aligned client
posture. Reconnect after a server restart is connection-EOF-based and
fast (not the 3×heartbeat path), cursor-exact, zero loss. Full run
record: docs/manual-tests/opencode-2.4.5-2026-12-07.md.

---

## 12. Testing strategy

- **Unit:** envelope codec, cursor codec, per-source HMAC verifiers, SSRF
  classifier, token auth, adapter Configure/Rotate hooks.
- **Integration:** embedded NATS + in-memory SQLite; JetStream consumer
  lifecycle; retention behavior (truncation via ceiling eviction, Append
  duplicate window).
- **Spec-literal:** table tests straight from the extension text — error
  codes and cursor edge cases (M4), duplicate/out-of-order delivery chaos
  (M6) — so conformance at M7 confirms rather than discovers.
- **E2E:** SDK client custom methods for poll; a raw SSE client for push; an
  `httptest` receiver verifying deliveries with the official Standard
  Webhooks verifier for webhook-out.
- **Conformance:** the official MCP events scenarios when released; until
  then mcpkit's scenario set (the same rows our reference was graded
  against); plus the draft-compat matrix (§6).
- **Interop:** OpenCode (push); a ChatGPT-style webhook receiver harness
  (webhook-out).

---

## 13. Risks & mitigations

- **Beta spec churn** (SEP-3415 went Final Nov 2026; most deployed clients
  predate Final): thin engine, conformance-gated, mcpkit + TS PR as
  spec-in-practice oracles, additive-only envelope evolution.
- **Push idle cost (documented pre-alpha trade):** each `events/stream`
  polls at 200 ms — consumer-churn reads plus a per-tick authz
  re-check — measured at ≈350–400 concurrent streams per core,
  ≈0.25 MB each (2026-12-08; ledger in
  [#5](https://github.com/typographtech/notimux/issues/5)). The
  per-principal stream cap bounds provocation; the long-poll
  optimization is deferred behind a measured-need trigger and trades
  revocation promptness and session-statelessness for ~50× capacity.
  Variant B (idle-adaptive ticks) is rejected: it sells the 200 ms
  delivery floor.
- **Fork lifetime:** bounded by design with a two-stage exit; weekly rebase
  keeps drift a notification, not an incident.
- **Solo-maintained references:** cribbed, never depended on.
- **Client immaturity** (Claude/Cursor/VS Code have no native Events yet):
  poll is a universal fallback; webhook-out covers the clients that do
  exist.
- **Security surface:** per-source HMAC before anything is stored;
  delivery-time SSRF/IP validation with no redirects; unguessable stream
  IDs; hashed tokens; registration rate limits; body/Meta caps;
  untrusted-payload documentation.

---

## 14. Out of scope for v1 — doors deliberately left open

OAuth 2.1 for MCP authorization (bearer tokens now) · stream sharing/ACLs
between accounts (ownership is the whole model in v1) · quotas/metering/
billing · email digest / mobile push / dashboard
consumers · inbound email/SMS adapters · Server Card publication ·
no-expiry webhook TTLs. Each of these is expressible later as exactly one
package on the correct side of the spine. (Secret encryption at rest was
on this list; it shipped with the M2 review patch — ROADMAP §8.)
