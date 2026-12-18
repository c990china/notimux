-- Webhook-out message identity (issue #14, 2026-12-18): SEP-3415
-- reuses one webhook-id across every retry of a delivered message, and
-- the id was an in-memory map — after a restart JetStream redelivery
-- minted a fresh id, so a receiver deduping on webhook-id
-- double-processed the retry. This table keys that identity by
-- (subscription, position): minted at the first attempt, reused while
-- the broker holds the message pending, reclaimed by the engine pass
-- once the subscription's ack floor passes the position — a pending or
-- mid-attempt message always sits above the floor, so the sweep can
-- never take a live identity. Delivery position and retry state still
-- live in the broker; this is transport identity only, never a second
-- opinion on it. The cascade is deliberate — the opposite call from
-- 0004's FK-free stream_id, where a cascade would erase the row before
-- its goodbye envelope: nothing depends on these rows outliving their
-- subscription, so the row delete is exactly their lifetime. Every
-- teardown path (unsubscribe, revoke, account cascade) cleans them
-- atomically, no ordering to get right, no crash window.
--
-- seq is BIGINT for the position (int64): SQLite gives it INTEGER
-- affinity, a future Postgres backend needs the 64-bit type.
CREATE TABLE webhook_msg_ids (
    subscription_id TEXT NOT NULL REFERENCES webhook_subscriptions(id) ON DELETE CASCADE,
    seq             BIGINT NOT NULL,
    msg_id          TEXT NOT NULL,
    PRIMARY KEY (subscription_id, seq)
);
