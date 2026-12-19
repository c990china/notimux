// Package rss renders a stream's deliveries as an RSS 2.0 feed — the
// M7 seam proof (ROADMAP §3, §11): notimux's second consumer, a
// different protocol for a different audience (humans with a feed
// reader), importing only the spine (internal/core) and itself. The
// modularity gate is enforced mechanically by gate_test.go.
//
// Security model, stated plainly (SECURITY.md carries the operational
// version):
//
//   - The URL is the credential: /feeds/{streamID}.rss, where the
//     CSPRNG stream ID is the unguessable capability — the same
//     URL-as-credential family as every webhook token. Share the feed
//     URL like a password. Revocation is delete_stream; recreating the
//     stream mints a new ID. There is no per-feed rotation in v0.1
//     (tracked upstream of this package as an issue).
//   - The feed is content-blind by construction: it renders envelope
//     facts (position, received-at, event ID) and recorded transport
//     metadata — never the Blob. A leaked feed URL yields "a delivery
//     arrived at 14:02", never payload content — the degraded path of
//     ROADMAP §2 rule 5 is the security model.
//   - Unknown and deleted streams render an empty 200 feed: no
//     existence oracle (and none is possible — the package cannot
//     reach the store to distinguish, which is the gate working).
//
// Production behavior: stable GUIDs (`ntx:{stream}:{seq}`) so readers
// dedup instead of re-notifying on every poll; conditional GETs (ETag
// + Last-Modified → 304) so idle reader polling is free;
// Cache-Control: private so shared caches never retain
// credential-keyed responses; correct content-type, because some
// readers are picky.
package rss

import (
	"context"
	"encoding/xml"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/typograph/notimux/internal/core"
)

const (
	defaultMaxItems   = 50
	defaultTTLMinutes = 15

	// defaultBodyReadTimeout bounds a request body read when the
	// operator sets none (#20) — same value and rationale as the
	// ingest and REST surfaces.
	defaultBodyReadTimeout = 30 * time.Second

	feedPathPrefix = "/feeds/"
	feedSuffix     = ".rss"

	feedContentType = "application/rss+xml; charset=utf-8"

	// hintMaxRunes bounds the meta-derived tail of an item title.
	hintMaxRunes = 64
)

// Options configures the feed handler. Everything the feed knows
// arrives here; the package reads no configuration and no state of
// its own.
type Options struct {
	// Log is the event log (core.Log) — the spine, and the only
	// notimux dependency this package is permitted.
	Log core.Log
	// MaxItems bounds the feed window (newest first). Default 50.
	MaxItems int
	// TTLMinutes is the channel's <ttl> hint to readers. Default 15.
	TTLMinutes int
	// BodyReadTimeout bounds how long a request body may take to
	// arrive (issue #20): the feed never reads a body, so a trickled
	// one would otherwise squat net/http's post-handler drain — the
	// same availability hole as /hooks and /v1, closed the same way.
	// Zero means the default.
	BodyReadTimeout time.Duration
}

// Handler serves per-stream RSS 2.0 feeds at /feeds/{streamID}.rss
// (the suffix is optional — some readers strip extensions), behind
// the body read deadline (#20) — armed at entry and never cleared by
// us: net/http zeroes the conn deadline once a body drains, while the
// drain of a body this handler never reads inherits the armed
// deadline, releasing the goroutine a trickled request is squatting.
func Handler(opts Options) http.Handler {
	if opts.Log == nil {
		panic("rss: Options.Log is required")
	}
	maxItems := opts.MaxItems
	if maxItems <= 0 {
		maxItems = defaultMaxItems
	}
	ttl := opts.TTLMinutes
	if ttl <= 0 {
		ttl = defaultTTLMinutes
	}
	deadline := opts.BodyReadTimeout
	if deadline <= 0 {
		deadline = defaultBodyReadTimeout
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Unreachable in practice (nothing wraps w here); degrade to
		// the pre-deadline behavior rather than refuse.
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(deadline))
		serve(w, r, opts.Log, maxItems, ttl)
	})
}

func serve(w http.ResponseWriter, r *http.Request, log core.Log, maxItems, ttlMinutes int) {
	streamID, ok := streamIDFromPath(r.URL.Path)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "feed fetches are GET", http.StatusMethodNotAllowed)
		return
	}

	envs, tail, newest, err := window(r.Context(), log, streamID, maxItems)
	if err != nil {
		http.Error(w, "event log unavailable", http.StatusServiceUnavailable)
		return
	}

	w.Header().Set("Content-Type", feedContentType)
	w.Header().Set("Cache-Control", "private")
	etag := `"` + strconv.FormatInt(tail, 10) + `"`
	w.Header().Set("ETag", etag)
	var lastModified time.Time
	if !newest.IsZero() {
		lastModified = newest.UTC().Truncate(time.Second)
		w.Header().Set("Last-Modified", lastModified.Format(http.TimeFormat))
	}
	if notModified(r, etag, lastModified) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	_, _ = w.Write([]byte(renderFeed(streamID, envs, ttlMinutes, feedURL(r))))
}

// window reads the newest maxItems envelopes via the log alone — the
// seam proof's whole point. A missing or empty stream reads as empty
// (the log contract), which is also what unknown streams render: no
// existence oracle.
func window(ctx context.Context, log core.Log, streamID string, maxItems int) ([]core.Envelope, int64, time.Time, error) {
	tail, err := log.Tail(ctx, streamID)
	if err != nil {
		return nil, 0, time.Time{}, err
	}
	if tail <= 0 {
		return nil, 0, time.Time{}, nil
	}
	after := tail - int64(maxItems)
	if oldest, ok, oerr := log.OldestSeq(ctx, streamID); oerr != nil {
		return nil, 0, time.Time{}, oerr
	} else if ok && after < oldest-1 {
		after = oldest - 1 // retention floor: never read below what exists
	}
	if after < 0 {
		after = -1 // the log contract: read from the oldest retained
	}
	envs, err := log.Read(ctx, streamID, after, maxItems)
	if err != nil {
		return nil, tail, time.Time{}, err
	}
	var newest time.Time
	if len(envs) > 0 {
		newest = envs[len(envs)-1].ReceivedAt
	}
	return envs, tail, newest, nil
}

// notModified honors the conditional GET: If-None-Match takes
// precedence over If-Modified-Since (RFC 9110), and a matching
// validator answers 304 with no body.
func notModified(r *http.Request, etag string, lastModified time.Time) bool {
	if inm := r.Header.Get("If-None-Match"); inm != "" {
		for _, candidate := range strings.Split(inm, ",") {
			candidate = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(candidate), "W/"))
			if candidate == etag || candidate == "*" {
				return true
			}
		}
		return false
	}
	if ims := r.Header.Get("If-Modified-Since"); ims != "" && !lastModified.IsZero() {
		if t, err := http.ParseTime(ims); err == nil && !lastModified.After(t) {
			return true
		}
	}
	return false
}

// streamIDFromPath extracts the stream ID from /feeds/{id}.rss.
func streamIDFromPath(path string) (string, bool) {
	rest, ok := strings.CutPrefix(path, feedPathPrefix)
	if !ok {
		return "", false
	}
	rest = strings.TrimSuffix(rest, feedSuffix)
	rest = strings.Trim(rest, "/")
	if rest == "" || strings.Contains(rest, "/") {
		return "", false
	}
	return rest, true
}

// feedURL reconstructs the feed's own address for the channel link
// (cosmetic — readers do not dereference it).
func feedURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host + r.URL.Path
}

// renderFeed emits RSS 2.0 to Atom-grade strictness: full escaping of
// everything not minted here, RFC-1123Z dates, stable GUIDs, and
// items newest first.
func renderFeed(streamID string, envs []core.Envelope, ttlMinutes int, link string) string {
	var b strings.Builder
	b.WriteString(xml.Header)
	b.WriteString("<rss version=\"2.0\">\n<channel>\n")
	fmt.Fprintf(&b, "<title>%s</title>\n", esc("notimux stream "+streamID))
	fmt.Fprintf(&b, "<link>%s</link>\n", esc(link))
	fmt.Fprintf(&b, "<description>%s</description>\n",
		esc("Delivery notifications for one notimux stream. Items carry envelope facts and recorded transport metadata only; payloads are never included."))
	fmt.Fprintf(&b, "<ttl>%d</ttl>\n", ttlMinutes)
	if len(envs) > 0 {
		fmt.Fprintf(&b, "<lastBuildDate>%s</lastBuildDate>\n",
			envs[len(envs)-1].ReceivedAt.UTC().Format(time.RFC1123Z))
	}
	for i := len(envs) - 1; i >= 0; i-- {
		renderItem(&b, streamID, envs[i])
	}
	b.WriteString("</channel>\n</rss>\n")
	return b.String()
}

func renderItem(b *strings.Builder, streamID string, env core.Envelope) {
	at := env.ReceivedAt.UTC()
	title := "delivery received at " + at.Format("15:04")
	if hint := metaHint(env.Meta); hint != "" {
		title += " — " + hint
	}
	fmt.Fprintf(b, "<item>\n<title>%s</title>\n", esc(title))
	fmt.Fprintf(b, "<guid isPermaLink=\"false\">ntx:%s:%d</guid>\n", esc(streamID), env.Seq)
	fmt.Fprintf(b, "<pubDate>%s</pubDate>\n", at.Format(time.RFC1123Z))
	fmt.Fprintf(b, "<description>%s</description>\n", esc(itemDescription(env)))
	b.WriteString("</item>\n")
}

// metaHint is the generic, source-blind title enrichment: the recorded
// transport metadata's values, sorted-key order, truncated. For a
// github stream that renders the event type ("push"); for a future
// email-in stream, whatever its adapter allowlists (sender, subject).
// Values only — the feed never interprets keys, and never the payload.
func metaHint(meta map[string]string) string {
	if len(meta) == 0 {
		return ""
	}
	hint := strings.Join(metaValues(meta), ", ")
	if utf8.RuneCountInString(hint) > hintMaxRunes {
		hint = string([]rune(hint)[:hintMaxRunes])
	}
	return hint
}

// itemDescription is the envelope in prose: when it arrived, its
// dedup identity, and the transport metadata recorded verbatim.
func itemDescription(env core.Envelope) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Received %s. EventId: %s.",
		env.ReceivedAt.UTC().Format(time.RFC3339), env.EventID)
	for _, k := range metaKeys(env.Meta) {
		fmt.Fprintf(&b, "\n%s: %s", k, env.Meta[k])
	}
	return b.String()
}

func metaKeys(meta map[string]string) []string {
	keys := make([]string, 0, len(meta))
	for k := range meta {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func metaValues(meta map[string]string) []string {
	vals := make([]string, 0, len(meta))
	for _, k := range metaKeys(meta) {
		if v := strings.TrimSpace(meta[k]); v != "" {
			vals = append(vals, v)
		}
	}
	return vals
}

// esc renders a string as XML text: escapes the five XML specials and
// drops the control characters XML 1.0 forbids. Metadata is recorded
// verbatim from untrusted transports — it must render inert.
func esc(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '&':
			b.WriteString("&amp;")
		case '"':
			b.WriteString("&#34;")
		case '\'':
			b.WriteString("&#39;")
		default:
			if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
				continue // XML 1.0 forbidden control character
			}
			b.WriteRune(r)
		}
	}
	return b.String()
}
