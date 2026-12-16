package api

import (
	"context"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/typograph/notimux/internal/config"
	"github.com/typograph/notimux/internal/core/logtest"
	"github.com/typograph/notimux/internal/ingest"
	"github.com/typograph/notimux/internal/store"
	"github.com/typograph/notimux/internal/streams"
)

type removedGrant struct {
	streamID, subID string
}

type recordingRemover struct {
	removed []removedGrant
}

func (r *recordingRemover) Remove(_ context.Context, streamID, subID string) error {
	r.removed = append(r.removed, removedGrant{streamID, subID})
	return nil
}

func TestRevokeRemovesCreatorGrant(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "revoke.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	svc := streams.New(streams.Options{
		Store:         st,
		Log:           logtest.NewMem(),
		Registry:      ingest.NewRegistry(ingest.GitHubAdapter{}),
		BaseURL:       "https://hooks.example.com",
		MaxPerAccount: 20,
		Logger:        slog.New(slog.DiscardHandler),
	})
	srv := New(config.Config{}, st, svc, slog.New(slog.DiscardHandler))
	rem := &recordingRemover{}
	srv.SetSubscriptionRemover(rem)
	h := srv.Handler()

	_, body, token := register(t, h, "owner", "")
	acctID, _ := body["agent_id"].(string)
	toks, err := st.ListTokens(ctx, acctID)
	if err != nil || len(toks) != 1 {
		t.Fatalf("tokens for %q: %+v %v body %v", acctID, toks, err, body)
	}
	now := time.Now().UTC()
	sub := store.WebhookSubscription{
		ID:             "sub_rest",
		OwnerAccount:   acctID,
		StreamID:       "strm_rest",
		URL:            "https://cb.example/rest",
		EventName:      "github.webhook",
		Arguments:      `{"stream":"strm_rest"}`,
		Secret:         "whsec_do_not_list",
		Status:         store.WebhookSubActive,
		ExpiresAt:      now.Add(time.Hour),
		CreatedAt:      now,
		UpdatedAt:      now,
		CreatedByToken: toks[0].ID,
	}
	if err := st.UpsertWebhookSubscription(ctx, &sub, time.Hour); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	listed := authed(t, h, http.MethodGet, "/v1/subscriptions", token, "")
	if listed.Code != http.StatusOK {
		t.Fatalf("list: %d %s", listed.Code, listed.Body.String())
	}
	if strings.Contains(listed.Body.String(), "whsec_do_not_list") {
		t.Fatalf("list returned the secret: %s", listed.Body.String())
	}
	if !strings.Contains(listed.Body.String(), "https://cb.example/rest") {
		t.Fatalf("list missed the URL: %s", listed.Body.String())
	}

	revoked := authed(t, h, http.MethodDelete, "/v1/tokens/"+toks[0].ID, token, "")
	if revoked.Code != http.StatusNoContent {
		t.Fatalf("revoke: %d %s", revoked.Code, revoked.Body.String())
	}
	if len(rem.removed) != 1 || rem.removed[0].subID != "sub_rest" || rem.removed[0].streamID != "strm_rest" {
		t.Fatalf("removed = %+v", rem.removed)
	}
	if _, err := st.GetWebhookSubscription(ctx, "sub_rest"); err == nil {
		t.Fatal("grant survived revoke")
	}
}
