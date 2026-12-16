// The MCP Events consumer, push mode (M5 of ROADMAP.md §6): events/stream
// — a long-lived request per subscription. The handler confirms with
// notifications/events/active, replays the backlog, then delivers live
// events and granted heartbeats (which carry cursor advancement), and
// ends with notifications/events/terminated on revocation and a final
// result frame. Reconnection is client-driven: re-issue events/stream
// with the last persisted cursor.
//
// The notifications are emitted through the fork's ServerSession.Notify
// (FORK.md: plumbing only) with the handler's ctx, which routes them
// onto this request's response stream.
package mcp

import (
	"context"
	"encoding/json"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/typograph/notimux/internal/core"
)

const (
	eventsMethodStream = "events/stream"

	notificationActive     = "notifications/events/active"
	notificationEvent      = "notifications/events/event"
	notificationHeartbeat  = "notifications/events/heartbeat"
	notificationTerminated = "notifications/events/terminated"
)

// Push heartbeat bounds (spec: honor the client's suggestion within the
// server's own bounds; 30s recommended default; keep below intermediary
// idle timeouts, commonly 60–100s).
const (
	minHeartbeat     = time.Second
	maxHeartbeat     = 60 * time.Second
	defaultHeartbeat = 30 * time.Second
)

// readTick is how often the live loop checks for new events. A
// pre-alpha choice: simple and correct, but under many concurrent
// streams the idle ticks are wasted indexed reads. The optimization
// path, when it matters, is a JetStream pull consumer (or an
// idle-adaptive interval still bounded by the heartbeat grant).
// Heartbeats ride the same ticker, adding at most one readTick of
// jitter to a grant that is >=1s — harmless against the client's
// 3x-granted reconnect rule.
const readTick = 200 * time.Millisecond

// StreamEventsParams per the spec: name + arguments identify the
// subscription; cursor optional and nullable (absent == null, meaning
// start from now); maxAgeMs bounds replay; heartbeatMs is the client's
// suggested interval.
type StreamEventsParams struct {
	mcp.ParamsBase
	Name        string          `json:"name"`
	Arguments   json.RawMessage `json:"arguments,omitempty"`
	Cursor      *string         `json:"cursor,omitempty"`
	MaxAgeMs    *int64          `json:"maxAgeMs,omitempty"`
	HeartbeatMs *int64          `json:"heartbeatMs,omitempty"`
}

// StreamEventsResult is the final frame: an empty result that carries
// only resultType and the subscription id in _meta (the spec's
// StreamEventsResult). Clients MUST NOT depend on receiving it.
type StreamEventsResult struct {
	mcp.ResultBase
	ResultType string `json:"resultType"`
}

// Notification param shapes (unexported: engine-internal). Every one
// carries the parent request's JSON-RPC id in _meta.subscriptionId —
// the correlation key the core protocol defines for subscription
// streams.
type eventsActiveParams struct {
	mcp.ParamsBase
	Cursor      string `json:"cursor"`
	Truncated   bool   `json:"truncated"`
	HeartbeatMs int64  `json:"heartbeatMs"`
}

type eventsEventParams struct {
	mcp.ParamsBase
	EventID   string         `json:"eventId"`
	Name      string         `json:"name"`
	Timestamp time.Time      `json:"timestamp"`
	Data      map[string]any `json:"data"`
	Cursor    string         `json:"cursor"`
}

type eventsHeartbeatParams struct {
	mcp.ParamsBase
	Cursor string `json:"cursor"`
}

type eventsTerminatedParams struct {
	mcp.ParamsBase
	Error jsonrpc.Error `json:"error"`
}

func (s *Server) registerEventsStream() {
	mcp.AddReceivingCustomMethod(s.sdk, eventsMethodStream,
		func(ctx context.Context, ss *mcp.ServerSession, params *StreamEventsParams) (*StreamEventsResult, error) {
			return s.streamEvents(ctx, ss, params)
		})
}

// streamEvents runs the push loop for one subscription. Errors before
// the first frame answer the request with a JSON-RPC error (no stream);
// after that, the stream is closed with a final result frame, with
// notifications/events/terminated when the cause is revocation.
func (s *Server) streamEvents(ctx context.Context, ss *mcp.ServerSession, params *StreamEventsParams) (*StreamEventsResult, error) {
	// Authorization — same bar as poll, re-checked during delivery.
	// The token id is captured now. A missing id does not open the
	// stream. The tick re-reads revoked_at for this id and does not
	// call AccountByTokenHash (that writes last_used_at).
	owner, tokenID, err := s.requireCaller(ctx, nil)
	if err != nil {
		return nil, err
	}
	et, ok := lookupEventType(params.Name)
	if !ok {
		return nil, errNotFoundEvent(params.Name)
	}
	var args pollArguments
	if len(params.Arguments) == 0 {
		return nil, errInvalidParams("arguments are required")
	}
	if err := json.Unmarshal(params.Arguments, &args); err != nil || args.Stream == "" {
		return nil, errInvalidParams("arguments.stream is required")
	}
	st, err := s.opts.Store.GetStream(ctx, args.Stream)
	if err != nil || st.OwnerAccount != owner.ID {
		return nil, errForbidden("no such stream")
	}
	if et.source != "" && st.Source != et.source {
		return nil, errForbidden("event type does not serve this stream's source")
	}

	// Heartbeat grant: the client suggests, the server decides.
	heartbeat := defaultHeartbeat
	if params.HeartbeatMs != nil && *params.HeartbeatMs > 0 {
		heartbeat = time.Duration(*params.HeartbeatMs) * time.Millisecond
	}
	if heartbeat < minHeartbeat {
		heartbeat = minHeartbeat
	}
	if heartbeat > maxHeartbeat {
		heartbeat = maxHeartbeat
	}

	// maxAgeMs floor — ignored for null cursors (spec, Cursor Lifecycle).
	var floor time.Time
	if params.MaxAgeMs != nil {
		if *params.MaxAgeMs < 0 {
			return nil, errInvalidParams("maxAgeMs must be non-negative")
		}
		if params.Cursor != nil {
			floor = time.Now().Add(-time.Duration(*params.MaxAgeMs) * time.Millisecond)
		}
	}

	// Initial position: null cursor starts from now (the tail); a
	// supplied cursor must decode, and a retention gap resets to the
	// oldest retained envelope with truncated: true.
	var afterSeq int64
	truncated := false
	if params.Cursor == nil || *params.Cursor == "" {
		tail, err := s.log().Tail(ctx, args.Stream)
		if err != nil {
			return nil, errInternal("log unavailable")
		}
		afterSeq = tail
	} else {
		seq, err := decodePollCursor(*params.Cursor, args.Stream)
		if err != nil {
			return nil, errInvalidParams("invalid cursor")
		}
		afterSeq = seq
		if oldest, ok, err := s.log().OldestSeq(ctx, args.Stream); err == nil && ok && afterSeq < oldest-1 {
			afterSeq = oldest - 1
			truncated = true
		}
	}

	// The per-(principal, event type) concurrent-stream cap (ROADMAP
	// §7): every events/stream is a goroutine, a connection, and a
	// 200ms tick loop, so live streams are bounded like every other
	// per-request surface — a runaway guard sized far above honest
	// use, never a quota that three streams on one type could hit
	// (the spec exempts them). The refusal answers -32025 with the
	// limit named, before the SSE opens; the slot frees on every exit
	// path.
	if !s.pushSlots.take(owner.ID, et.Name, s.opts.MaxPushStreams) {
		return nil, errResourceExhausted("streams", s.opts.MaxPushStreams)
	}
	defer s.pushSlots.release(owner.ID, et.Name)

	subID, hasSubID := mcp.RequestID(ctx)
	send := func(method string, p mcp.Params) error {
		if hasSubID {
			// _meta.subscriptionId on every frame: the correlation key.
			p.SetMeta(map[string]any{"io.modelcontextprotocol/subscriptionId": subID.Raw()})
		}
		return ss.Notify(ctx, method, p)
	}

	// Confirmation first (spec: active before events).
	if err := send(notificationActive, &eventsActiveParams{
		Cursor:      encodePollCursor(args.Stream, afterSeq),
		Truncated:   truncated,
		HeartbeatMs: heartbeat.Milliseconds(),
	}); err != nil {
		return nil, errInternal("stream open failed")
	}

	lastSeq := afterSeq
	floorNotified := truncated // report skips (retention or floor) once
	heartbeatAt := time.Now().Add(heartbeat)

	emit := func(env core.Envelope) error {
		return send(notificationEvent, &eventsEventParams{
			EventID:   env.EventID,
			Name:      et.Name,
			Timestamp: env.ReceivedAt,
			Data:      occurrenceData(env),
			Cursor:    encodePollCursor(args.Stream, env.Seq),
		})
	}

	ticker := time.NewTicker(readTick)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			// The client went away (HTTP abort) or cancelled. No final
			// frame is possible; release the subscription.
			return finalFrameIfKnown(subID, hasSubID), nil

		case <-ticker.C:
			// Delivery-time authorization: on every batch and every
			// heartbeat, the stream must still exist and still belong
			// to the caller, and the token that opened the stream must
			// still be live (spec: re-check at delivery; terminate on
			// revoke). A database error on the token lookup is not a
			// revoke — SQLITE_BUSY must not drop a live stream.
			envs, err := s.log().Read(ctx, args.Stream, lastSeq, 256)
			if err != nil {
				return finalFrameIfKnown(subID, hasSubID), nil
			}
			terminate := func() (*StreamEventsResult, error) {
				_ = send(notificationTerminated, &eventsTerminatedParams{
					Error: jsonrpc.Error{
						Code:    codeForbidden,
						Message: "Forbidden",
						Data:    rawJSON(map[string]string{"reason": "access revoked"}),
					},
				})
				return finalFrameIfKnown(subID, hasSubID), nil
			}
			if cur, err := s.opts.Store.GetStream(ctx, args.Stream); err != nil || cur.OwnerAccount != owner.ID {
				return terminate()
			}
			revoked, err := s.tokenIsRevoked(ctx, tokenID)
			if err != nil {
				if s.opts.Logger != nil {
					s.opts.Logger.Warn("token revoke check failed", "err", err)
				}
			} else if revoked {
				return terminate()
			}

			for _, env := range envs {
				// Retention gaps mid-stream: a position jump means
				// events were evicted between deliveries — a fresh
				// active frame says so, and delivery continues.
				if env.Seq > lastSeq+1 {
					_ = send(notificationActive, &eventsActiveParams{
						Cursor:      encodePollCursor(args.Stream, env.Seq-1),
						Truncated:   true,
						HeartbeatMs: heartbeat.Milliseconds(),
					})
				}
				lastSeq = env.Seq
				if !floor.IsZero() && env.ReceivedAt.Before(floor) {
					// Discarded by the floor: consumed (the cursor
					// advances past them), reported once.
					if !floorNotified {
						_ = send(notificationActive, &eventsActiveParams{
							Cursor:      encodePollCursor(args.Stream, env.Seq),
							Truncated:   true,
							HeartbeatMs: heartbeat.Milliseconds(),
						})
						floorNotified = true
					}
					continue
				}
				if err := emit(env); err != nil {
					return finalFrameIfKnown(subID, hasSubID), nil
				}
				heartbeatAt = time.Now().Add(heartbeat)
			}

			// Heartbeat: the liveness signal, carrying the position
			// checked up to so quiet periods still advance the
			// client's persisted cursor.
			if time.Now().After(heartbeatAt) {
				if err := send(notificationHeartbeat, &eventsHeartbeatParams{
					Cursor: encodePollCursor(args.Stream, lastSeq),
				}); err != nil {
					return finalFrameIfKnown(subID, hasSubID), nil
				}
				heartbeatAt = time.Now().Add(heartbeat)
			}
		}
	}
}

// finalFrameIfKnown closes the stream gracefully: resultType complete,
// the subscription id in _meta.
func finalFrameIfKnown(subID jsonrpc.ID, has bool) *StreamEventsResult {
	res := &StreamEventsResult{ResultType: "complete"}
	if has {
		res.SetMeta(map[string]any{"io.modelcontextprotocol/subscriptionId": subID.Raw()})
	}
	return res
}
