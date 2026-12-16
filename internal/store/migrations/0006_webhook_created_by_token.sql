-- created_by_token attributes a webhook-out grant to the bearer that
-- created it. Nullable: rows written before this column have no creator
-- and are not deleted when a token is revoked. Revoke sets revoked_at
-- and does not delete the token row, so this is not a foreign key —
-- the revoke path deletes the grants it can attribute.
ALTER TABLE webhook_subscriptions ADD COLUMN created_by_token TEXT;
CREATE INDEX idx_webhook_subscriptions_creator ON webhook_subscriptions(created_by_token);
