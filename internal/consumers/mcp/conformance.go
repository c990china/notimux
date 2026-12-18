// The conformance profile: the events_conformance_* fixture tools the
// official SEP-3415 suite probes for (modelcontextprotocol/
// conformance#521). Registered ONLY when Options.ConformanceControls
// is set — NOTIMUX_CONFORMANCE_CONTROLS=true, default false, never
// documented for production.
//
// The profile's rule, per the suite's own design ("the fixture
// controls gate the trigger, never the behaviour"): report what the
// suite needs to know, construct what it cannot hold, and leave every
// product path untouched. Concretely:
//
//   - quota            reports the per-principal stream cap (read-only
//     configuration) so the suite probes the right
//     surface for the -32025 row;
//   - subscribe_as      creates a synthetic second tenant's
//     subscription — identity-only, deliberately
//     lapsed so the engine suspends it (no delivery
//     attempts, no termination; the row survives the
//     run and GCs after the grace window). Operator-
//     only (#23): the caller's account ID must be in
//     ConformanceOperators, else the tool refuses —
//     the mint is not a capability of any authenticated
//     account. quota and subscription_exists stay open
//     to any caller; both are read-only, and the exists
//     check resolves only fixture names — after a legit
//     mint any caller can still read that fixture row,
//     the accepted residual.
//   - subscription_exists reports registry survival, which is how the
//     cross-tenant row grades that one principal's
//     unsubscribe cannot touch another's grant.
//
// Known suite limitation, recorded in the conformance run record: the
// cross-tenant probe sends `arguments: {}` for its own subscription,
// which is statically invalid against notimux's required-`stream`
// inputSchema — so that row grades FAILURE with a -32602 reason even
// where the control exists. The isolation itself is pinned by the
// subscription tests (the id derives from the principal, and foreign
// keys read as NotFound).
package mcp

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"slices"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/typograph/notimux/internal/store"
)

// mintFixtureSecret mints a spec-valid whsec_ for synthetic rows.
func mintFixtureSecret() (string, error) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return "whsec_" + base64.StdEncoding.EncodeToString(raw), nil
}

func (s *Server) registerConformanceControls() {
	// quota — read-only: the suite's readQuota JSON.parses the tool's
	// text content, so the typed result marshals to exactly the
	// {"name","max"} shape it expects. The reported type is
	// webhook.received — the untyped view, serving any stream — and
	// deliberately NOT the type the scenarios' own probes stream:
	// the quota probe fills the reported type to its cap, and the
	// spec's three-streams-stay-open MUST probes its own type
	// separately; per-type accounting keeps them from crowding each
	// other.
	type quotaOut struct {
		Name string `json:"name"`
		Max  int64  `json:"max"`
	}
	mcp.AddTool(s.sdk, &mcp.Tool{
		Name:        "events_conformance_quota",
		Description: "Conformance fixture (NOT for production): reports a per-principal, per-event-type concurrent events/stream cap, as JSON text {\"name\":\"<event type>\",\"max\":<n>}, so the SEP-3415 suite can probe the -32025 quota on the right surface.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, quotaOut, error) {
		return nil, quotaOut{Name: "webhook.received", Max: s.opts.MaxPushStreams}, nil
	})

	// subscribe_as — creates the synthetic second tenant's subscription
	// and answers its id as bare text (the suite compares it against
	// the first principal's id and reads nothing else from it).
	type subscribeAsIn struct {
		Principal string `json:"principal" jsonschema:"the synthetic second tenant's principal"`
		Name      string `json:"name"      jsonschema:"the event type"`
		URL       string `json:"url"       jsonschema:"the callback URL"`
	}
	type plainOut struct{}
	mcp.AddTool(s.sdk, &mcp.Tool{
		Name:        "events_conformance_subscribe_as",
		Description: "Conformance fixture (NOT for production): creates a synthetic second tenant's subscription to the given event type and callback, and answers its id as text. The row is identity-only and deliberately lapsed — the delivery engine suspends it, so nothing is ever POSTed to the callback. Restricted to operator accounts (NOTIMUX_CONFORMANCE_OPERATORS); any other caller is refused.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in subscribeAsIn) (*mcp.CallToolResult, plainOut, error) {
		// Operator-only mint (#23): the middleware authenticates every
		// caller, but the fixture account bypasses the invite gate and
		// the account ceiling — privileges no ordinary account has — so
		// the caller must be an account the operator nominated at boot.
		// An empty list refuses everyone: fail closed.
		caller, err := s.principal(ctx, req.Extra)
		if err != nil {
			return nil, plainOut{}, err
		}
		if !slices.Contains(s.opts.ConformanceOperators, caller.ID) {
			return nil, plainOut{}, errors.New(
				"events_conformance_subscribe_as is restricted to operator accounts; set NOTIMUX_CONFORMANCE_OPERATORS")
		}
		if in.Principal == "" {
			return nil, plainOut{}, errors.New("principal is required")
		}
		et, ok := lookupEventType(in.Name)
		if !ok {
			return nil, plainOut{}, errors.New("unknown event type")
		}
		secret, err := mintFixtureSecret()
		if err != nil {
			return nil, plainOut{}, err
		}
		// The synthetic principal needs a real account row (the
		// registry's owner FK) — find-or-create by fixture name, so
		// repeated calls and the exists check resolve the same one.
		const fixturePrefix = "conformance-fixture:"
		fixture, err := s.opts.Store.AccountByName(ctx, fixturePrefix+in.Principal)
		if errors.Is(err, store.ErrNotFound) {
			fixture, err = s.opts.Store.CreateAccount(ctx, fixturePrefix+in.Principal)
		}
		if err != nil {
			return nil, plainOut{}, err
		}
		now := time.Now()
		// The synthetic subscription: keyed (account, url, name, {})
		// per the suite's probe, and EXPIRED an hour ago — the lease is
		// lapsed, so the engine suspends it (no deliveries, no
		// termination) while the registry keeps it for the
		// subscription_exists check. It GCs after the expiry grace.
		sub := store.WebhookSubscription{
			ID:           subscriptionID(fixture.ID, in.URL, et.Name, "{}"),
			OwnerAccount: fixture.ID,
			StreamID:     "",
			URL:          in.URL,
			EventName:    et.Name,
			Arguments:    "{}",
			Secret:       secret,
			Status:       store.WebhookSubActive,
			ExpiresAt:    now.Add(-time.Hour),
			CreatedAt:    now,
			UpdatedAt:    now,
		}
		if err := s.opts.Store.UpsertWebhookSubscription(ctx, &sub, secretRotationGrace); err != nil {
			return nil, plainOut{}, err
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: sub.ID}},
		}, plainOut{}, nil
	})

	// subscription_exists — the suite compares the text to "true".
	type existsIn struct {
		Principal string `json:"principal" jsonschema:"the synthetic tenant's principal"`
		Name      string `json:"name"      jsonschema:"the event type"`
		URL       string `json:"url"       jsonschema:"the callback URL"`
	}
	mcp.AddTool(s.sdk, &mcp.Tool{
		Name:        "events_conformance_subscription_exists",
		Description: "Conformance fixture (NOT for production): reports as text whether the given principal's subscription to the given event type and callback still exists — how the SEP-3415 suite grades that one tenant's unsubscribe cannot touch another's.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in existsIn) (*mcp.CallToolResult, plainOut, error) {
		answer := "false"
		// Resolve only — never create: an unknown principal reads
		// false, not a new account.
		if fixture, err := s.opts.Store.AccountByName(ctx, "conformance-fixture:"+in.Principal); err == nil {
			if _, err := s.opts.Store.GetWebhookSubscriptionByKey(ctx, fixture.ID, in.URL, in.Name, "{}"); err == nil {
				answer = "true"
			}
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: answer}},
		}, plainOut{}, nil
	})
}
