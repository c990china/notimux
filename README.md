# notimux

**A notification muxer for agents.** notimux receives webhooks from the world —
GitHub, Stripe, anything that speaks [Standard Webhooks] — stores each stream
durably, and delivers events to subscribing agents over the [MCP Events
extension][events] (`io.modelcontextprotocol/events`).

It is designed so that agents are the *first* consumer, not the only one. The
core is content-blind, so RSS feeds, email digests, or a phone app can read the
same streams later without touching the machinery underneath.

[standard webhooks]: https://www.standardwebhooks.com/
[events]: https://modelcontextprotocol.io/extensions/events/overview

## Status

Pre-alpha, working end to end, **v0.1.1** — M0–M7 are built:
the core log, MCP stream tools, all four ingest adapters, all three
Events delivery modes (poll, push, webhook-out), conformance-graded
against the official SEP-3415 suite (with recorded scores and failure
taxonomy), the RSS seam proof, and self-host deploy artifacts. The
full journey below runs today and has been verified against real
clients. See [ROADMAP.md](ROADMAP.md) for the plan and the reasoning.

## The shape

```
 INGEST ADAPTERS                CORE (the spine)                    CONSUMERS
 (verify → mint envelope →     (knows neither side)                (read → deliver in own
  append)                                                            protocol, own their state)

 webhook: github ──┐           ┌──────────────────────────┐    ┌─ MCP events (v1)
 webhook: stripe ──┤           │ accounts + tokens        │    │    events/list · poll ·
 webhook: swh ─────┼─ Envelope─▶ streams + ownership      │─▶─┤    stream (push) ·
 webhook: generic ─┤           │ retention policy         │    │    subscribe (webhook-out)
 email-in (later) ─┤           │                          │    ├─ RSS/Atom feed (later)
 sms-in (later)   ─┘           │        EVENT LOG         │    ├─ email digest (later)
                               │  NATS JetStream (embed   │    ├─ phone-app API (later)
                               │  or cluster):            │    └─ web dashboard (later)
                               │  evt.{stream} · seq ·    │
                               │  replay · per-consumer   │
                               │  JetStream consumers     │
                               └──────────────────────────┘
```

## Design stance

notimux is a **dumb, trustworthy pipe**:

- **Opaque by construction.** The core stores raw delivery bytes it never
  parses. Interpretation ("what kind of event is this?") is consumer-side and
  read-time. A future end-to-end-encrypted stream — whose payloads notimux
  cannot read — still works: for such streams notimux's value is durable
  transport, delivery mechanics, and subscription semantics, not content
  services.
- **Three-carve.** Ingest adapters, a content-blind core, and consumers. A new
  ingestion method costs one ingest adapter; a new consumption method costs
  one consumer package; neither touches the other side or the core.
- **Credentials follow their adapter.** A webhook ingestion widget handles
  secrets the way webhook endpoints always have (per-stream HMAC shared with
  the sender). A future email-in widget cannot work that way and will own a
  different solution — SPF/DKIM, allowlists, rate limits — its own abuse
  model. Consumers own their delivery credentials. The core owns only
  account identity.

## The agent's journey (live; deployment packaging included)

```
1. POST /v1/agents {"name":"ci-bot"}  →  {agent_id, token: "ntmx_…"}   (no email)
2. connect the MCP server at /mcp (Streamable HTTP, Bearer token)
3. tool: create_stream {source:"github"}
      →  {webhook_url, secret, setup_instructions}
4. paste the URL + secret into the GitHub repo's webhook settings
   (Stripe is the reverse: Stripe generates the secret, so the agent calls
     set_stream_secret with it)
5. subscribe — any mode the client supports:
       events/poll               stateless, resume from cursor
       events/stream             push, long-lived SSE with heartbeats
       events/subscribe          signed webhook-out to the agent's own URL
```

A human with a feed reader can watch the same stream at
`/feeds/{stream_id}.rss` — metadata only, never payloads. The full
wire contract is in the [agent guide](docs/agents.md).

## Quickstart

```sh
# self-host: a single static binary with embedded NATS + SQLite
notimux serve --addr :8080 --base-url https://hooks.example.com

# or with docker
docker compose -f deploy/compose.single.yml up -d

# SaaS-style deployment: stateless replicas + external NATS + Postgres
# (deferred to the SaaS path — see ROADMAP §9)
```

**Platform support:** Linux servers and the Alpine container in
`deploy/`. Native Windows is not a supported server target; WSL and
Docker Desktop run the Linux binary.

## Documentation

| Doc | What |
| --- | --- |
| [ROADMAP.md](ROADMAP.md) | The plan: data model, architecture, storage, SDK strategy, milestones |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to contribute; the invariants PRs are reviewed against |
| [FORK.md](FORK.md) | The go-sdk fork: scope, lifecycle, and removal criteria |
| [SECURITY.md](SECURITY.md) | Reporting vulnerabilities; security model summary |
| [docs/self-host.md](docs/self-host.md) | Operator's manual: knobs, TLS, backups, feeds, restarts |
| [docs/agents.md](docs/agents.md) | Agent author's guide: the wire contract, all three modes |
| [docs/conformance/](docs/conformance/) | Official SEP-3415 suite run records: scores and failure taxonomy |
| [docs/manual-tests/](docs/manual-tests/) | Real-client run records (OpenCode 2.4.5) |

## License

[MIT](LICENSE)
