package rss

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/typograph/notimux/internal/core"
	"github.com/typograph/notimux/internal/core/logtest"
)

// The feed's contract tests. encoding/xml is the oracle — if the
// escaping or structure were wrong, the strict parser would say so,
// which is stronger than substring assertions.

type parsedFeed struct {
	XMLName xml.Name      `xml:"rss"`
	Channel parsedChannel `xml:"channel"`
}

type parsedChannel struct {
	Title         string       `xml:"title"`
	Link          string       `xml:"link"`
	Description   string       `xml:"description"`
	TTL           int          `xml:"ttl"`
	LastBuildDate string       `xml:"lastBuildDate"`
	Items         []parsedItem `xml:"item"`
}

type parsedItem struct {
	Title       string `xml:"title"`
	GUID        string `xml:"guid"`
	PubDate     string `xml:"pubDate"`
	Description string `xml:"description"`
}

func newFeedServer(t *testing.T, log *logtest.Mem, opts func(*Options)) *httptest.Server {
	t.Helper()
	o := Options{Log: log}
	if opts != nil {
		opts(&o)
	}
	ts := httptest.NewServer(Handler(o))
	t.Cleanup(ts.Close)
	return ts
}

func mustAppend(t *testing.T, log *logtest.Mem, streamID, eventID string, at time.Time, meta map[string]string) {
	t.Helper()
	env := &core.Envelope{
		StreamID:   streamID,
		EventID:    eventID,
		ReceivedAt: at,
		Blob:       []byte(`{"never":"rendered"}`),
		Meta:       meta,
	}
	if err := log.Append(context.Background(), env); err != nil {
		t.Fatalf("append: %v", err)
	}
}

func fetchFeed(t *testing.T, url string, header map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	return resp
}

func parseFeed(t *testing.T, r io.Reader) parsedFeed {
	t.Helper()
	var f parsedFeed
	dec := xml.NewDecoder(r)
	dec.Strict = true
	if err := dec.Decode(&f); err != nil {
		t.Fatalf("feed did not parse as strict XML: %v", err)
	}
	return f
}

func TestFeedRendersNewestFirst(t *testing.T) {
	log := logtest.NewMem()
	const stream = "strm_feed_render"
	ts := newFeedServer(t, log, nil)

	base := time.Now().UTC()
	for i := 1; i <= 60; i++ {
		mustAppend(t, log, stream, fmt.Sprintf("evt_%d", i),
			base.Add(time.Duration(i)*time.Minute),
			map[string]string{"X-Github-Event": "push", "X-Github-Delivery": fmt.Sprintf("guid_%d", i)})
	}

	resp := fetchFeed(t, ts.URL+"/feeds/"+stream+".rss", nil)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != feedContentType {
		t.Fatalf("content type = %q", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "private" {
		t.Fatalf("cache-control = %q", cc)
	}
	if et := resp.Header.Get("ETag"); et != `"60"` {
		t.Fatalf("etag = %q, want the stream tail", et)
	}
	if resp.Header.Get("Last-Modified") == "" {
		t.Fatal("no Last-Modified on a non-empty feed")
	}

	feed := parseFeed(t, resp.Body)
	if len(feed.Channel.Items) != 50 {
		t.Fatalf("items = %d, want the 50-item window", len(feed.Channel.Items))
	}
	// Newest first, and the window is the newest 50 (seq 11..60).
	first := feed.Channel.Items[0]
	if !strings.Contains(first.GUID, ":60") {
		t.Fatalf("first item guid = %q, want seq 60", first.GUID)
	}
	last := feed.Channel.Items[49]
	if !strings.Contains(last.GUID, ":11") {
		t.Fatalf("last item guid = %q, want seq 11", last.GUID)
	}
	if !strings.Contains(first.Title, "delivery received at") {
		t.Fatalf("title = %q", first.Title)
	}
	if !strings.Contains(first.Title, "push") {
		t.Fatalf("title missed the meta hint: %q", first.Title)
	}
	if !strings.Contains(first.Description, "evt_60") {
		t.Fatalf("description missed the eventId: %q", first.Description)
	}
	// The payload never leaves the log.
	if strings.Contains(first.Description, "never") {
		t.Fatal("feed leaked blob content")
	}
}

func TestFeedEscapesAdversarialMeta(t *testing.T) {
	log := logtest.NewMem()
	const stream = "strm_feed_evil"
	ts := newFeedServer(t, log, nil)

	hostile := "<script>alert(\"x\")</script>\x00\x07"
	mustAppend(t, log, stream, "evt_evil", time.Now().UTC(),
		map[string]string{"X-Github-Event": hostile})

	resp := fetchFeed(t, ts.URL+"/feeds/"+stream+".rss", nil)
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	feed := parseFeed(t, bytes.NewReader(body)) // strict parser: the escaping must hold
	item := feed.Channel.Items[0]
	// The security property is on the WIRE: the raw body carries the
	// hostile value as escaped entities — it never appears as
	// parseable markup inside the document.
	if raw := string(body); strings.Contains(raw, "<script>") || !strings.Contains(raw, "&lt;script&gt;") {
		t.Fatalf("hostile value not inert on the wire: %q", raw)
	}
	// And it round-trips: the reader's decoded text is the literal
	// value, displayed as text, never interpreted.
	if !strings.Contains(item.Title, "<script>") {
		t.Fatalf("hostile value vanished from the decoded title: %q", item.Title)
	}
	if strings.Contains(string(body), "\x00") {
		t.Fatal("forbidden control character survived into the feed")
	}
}

func TestFeedGuidStableAcrossFetches(t *testing.T) {
	log := logtest.NewMem()
	const stream = "strm_feed_stable"
	ts := newFeedServer(t, log, nil)
	mustAppend(t, log, stream, "evt_a", time.Now().UTC(), map[string]string{"X-Github-Event": "push"})

	r1 := fetchFeed(t, ts.URL+"/feeds/"+stream+".rss", nil)
	f1 := parseFeed(t, r1.Body)
	r1.Body.Close()
	r2 := fetchFeed(t, ts.URL+"/feeds/"+stream+".rss", nil)
	f2 := parseFeed(t, r2.Body)
	r2.Body.Close()

	if len(f1.Channel.Items) != 1 || len(f2.Channel.Items) != 1 {
		t.Fatalf("items: %d then %d", len(f1.Channel.Items), len(f2.Channel.Items))
	}
	if f1.Channel.Items[0].GUID != f2.Channel.Items[0].GUID {
		t.Fatalf("guid drifted across fetches: %q vs %q", f1.Channel.Items[0].GUID, f2.Channel.Items[0].GUID)
	}
}

func TestFeedConditionalGet(t *testing.T) {
	log := logtest.NewMem()
	const stream = "strm_feed_cond"
	ts := newFeedServer(t, log, nil)
	at := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	mustAppend(t, log, stream, "evt_1", at, nil)
	url := ts.URL + "/feeds/" + stream + ".rss"

	first := fetchFeed(t, url, nil)
	etag := first.Header.Get("ETag")
	lm := first.Header.Get("Last-Modified")
	io.Copy(io.Discard, first.Body)
	first.Body.Close()
	if etag == "" || lm == "" {
		t.Fatalf("no validators: %q %q", etag, lm)
	}

	// Same validators → 304, both ways a reader asks.
	r := fetchFeed(t, url, map[string]string{"If-None-Match": etag})
	if r.StatusCode != http.StatusNotModified {
		t.Fatalf("If-None-Match: %d, want 304", r.StatusCode)
	}
	r.Body.Close()
	r = fetchFeed(t, url, map[string]string{"If-Modified-Since": lm})
	if r.StatusCode != http.StatusNotModified {
		t.Fatalf("If-Modified-Since: %d, want 304", r.StatusCode)
	}
	r.Body.Close()

	// A new delivery busts the validators.
	mustAppend(t, log, stream, "evt_2", time.Now().UTC(), nil)
	r = fetchFeed(t, url, map[string]string{"If-None-Match": etag, "If-Modified-Since": lm})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("stale validators: %d, want 200", r.StatusCode)
	}
	if r.Header.Get("ETag") == etag {
		t.Fatal("etag did not advance with the stream")
	}
	freshTag := r.Header.Get("ETag")
	io.Copy(io.Discard, r.Body)
	r.Body.Close()

	// If-None-Match takes precedence over a future If-Modified-Since
	// (RFC 9110): the matching ETag means 304 regardless.
	r = fetchFeed(t, url, map[string]string{
		"If-None-Match":     freshTag,
		"If-Modified-Since": "Mon, 02 Jan 2006 15:04:05 GMT",
	})
	if r.StatusCode != http.StatusNotModified {
		t.Fatalf("If-None-Match precedence: %d, want 304", r.StatusCode)
	}
	r.Body.Close()
}

func TestFeedUnknownStreamIsEmpty200(t *testing.T) {
	log := logtest.NewMem()
	ts := newFeedServer(t, log, nil)

	// An unknown stream and a known-but-empty stream render the same
	// empty feed — no existence oracle.
	known := "strm_feed_known_empty"
	if err := log.EnsureStream(context.Background(), known); err != nil {
		t.Fatalf("ensure: %v", err)
	}

	for _, id := range []string{"strm_feed_unknown", known} {
		resp := fetchFeed(t, ts.URL+"/feeds/"+id+".rss", nil)
		feed := parseFeed(t, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || len(feed.Channel.Items) != 0 {
			t.Fatalf("stream %s: status %d, %d items — want an indistinguishable empty feed", id, resp.StatusCode, len(feed.Channel.Items))
		}
	}
}

func TestFeedDeletedStreamReadsEmpty(t *testing.T) {
	// The revocation story: delete_stream is the feed's kill switch —
	// after deletion the URL renders an empty feed forever.
	log := logtest.NewMem()
	const stream = "strm_feed_gone"
	ts := newFeedServer(t, log, nil)
	mustAppend(t, log, stream, "evt_gone", time.Now().UTC(), nil)

	if r := fetchFeed(t, ts.URL+"/feeds/"+stream+".rss", nil); len(parseFeed(t, r.Body).Channel.Items) != 1 {
		t.Fatal("setup: feed did not render the event")
	} else {
		r.Body.Close()
	}
	if err := log.DeleteStream(context.Background(), stream); err != nil {
		t.Fatalf("delete: %v", err)
	}
	r := fetchFeed(t, ts.URL+"/feeds/"+stream+".rss", nil)
	defer r.Body.Close()
	if feed := parseFeed(t, r.Body); len(feed.Channel.Items) != 0 {
		t.Fatalf("deleted stream still serves %d items", len(feed.Channel.Items))
	}
}

func TestFeedRetentionFloor(t *testing.T) {
	log := logtest.NewMem()
	const stream = "strm_feed_retain"
	ts := newFeedServer(t, log, nil)
	base := time.Now().UTC()
	for i := 1; i <= 60; i++ {
		mustAppend(t, log, stream, fmt.Sprintf("evt_%d", i), base.Add(time.Duration(i)*time.Second), nil)
	}
	log.DropBefore(stream, 51)

	resp := fetchFeed(t, ts.URL+"/feeds/"+stream+".rss", nil)
	defer resp.Body.Close()
	feed := parseFeed(t, resp.Body)
	if len(feed.Channel.Items) != 10 {
		t.Fatalf("items = %d, want the 10 retained", len(feed.Channel.Items))
	}
	if !strings.Contains(feed.Channel.Items[0].GUID, ":60") {
		t.Fatalf("newest item guid = %q", feed.Channel.Items[0].GUID)
	}
}

func TestFeedPathRules(t *testing.T) {
	log := logtest.NewMem()
	ts := newFeedServer(t, log, nil)

	if r := fetchFeed(t, ts.URL+"/feeds/", nil); r.StatusCode != http.StatusNotFound {
		t.Fatalf("bare /feeds/: %d", r.StatusCode)
	} else {
		r.Body.Close()
	}
	if r := fetchFeed(t, ts.URL+"/feeds/a/b.rss", nil); r.StatusCode != http.StatusNotFound {
		t.Fatalf("nested path: %d", r.StatusCode)
	} else {
		r.Body.Close()
	}
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/feeds/x.rss", nil)
	if resp, err := http.DefaultClient.Do(req); err != nil {
		t.Fatalf("post: %v", err)
	} else if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d, want 405", resp.StatusCode)
	} else {
		resp.Body.Close()
	}
}

func TestFeedSuffixOptional(t *testing.T) {
	// Some readers and humans strip or mangle extensions; the feed
	// answers either shape.
	log := logtest.NewMem()
	const stream = "strm_feed_nosuffix"
	ts := newFeedServer(t, log, nil)
	mustAppend(t, log, stream, "evt_1", time.Now().UTC(), nil)

	for _, url := range []string{ts.URL + "/feeds/" + stream + ".rss", ts.URL + "/feeds/" + stream} {
		r := fetchFeed(t, url, nil)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", url, r.StatusCode)
		}
		if feed := parseFeed(t, r.Body); len(feed.Channel.Items) != 1 {
			t.Fatalf("%s: %d items", url, len(feed.Channel.Items))
		}
		r.Body.Close()
	}
}

// TestTrickledBodyIsCutOff pins #20 on the feed surface: the handler
// never reads a body, so a trickled POST would otherwise squat the
// post-handler drain — the 405 sits buffered while the goroutine
// blocks. The entry-armed deadline releases it.
func TestTrickledBodyIsCutOff(t *testing.T) {
	log := logtest.NewMem()
	ts := newFeedServer(t, log, func(o *Options) { o.BodyReadTimeout = 150 * time.Millisecond })

	// Headers promising 1024 bytes, then a few and silence: the body
	// never finishes.
	conn, err := net.DialTimeout("tcp", ts.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	req := "POST /feeds/strm_x.rss HTTP/1.1\r\n" +
		"Host: feeds\r\n" +
		"Content-Type: application/json\r\n" +
		"Content-Length: 1024\r\n\r\n" +
		`{"partial`
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatalf("write headers: %v", err)
	}

	// The cut must land inside the bound: the 405 arrives and the
	// server closes the connection (the body was never drained).
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("read deadline: %v", err)
	}
	resp, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("the trickle was never cut: %v", err)
	}
	if !strings.Contains(string(resp), "405 Method Not Allowed") {
		t.Fatalf("cut answer = %q, want the feed's 405", resp)
	}
}

// TestKeepAliveSurvivesTheDeadline pins the never-clear contract's
// other half: after a served request the conn deadline is net/http's
// again — cleared immediately for a bodyless GET — so the connection
// survives an idle gap past the deadline and serves the next request.
func TestKeepAliveSurvivesTheDeadline(t *testing.T) {
	log := logtest.NewMem()
	ts := newFeedServer(t, log, func(o *Options) { o.BodyReadTimeout = 150 * time.Millisecond })

	conn, err := net.DialTimeout("tcp", ts.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	get := "GET /feeds/strm_a.rss HTTP/1.1\r\nHost: feeds\r\n\r\n"

	fetch := func(tag string) {
		t.Helper()
		if _, err := conn.Write([]byte(get)); err != nil {
			t.Fatalf("%s: write: %v", tag, err)
		}
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("%s: a stale deadline killed the keep-alive: %v", tag, err)
		}
		_, _ = io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d", tag, resp.StatusCode)
		}
	}

	fetch("first GET")
	// Idle past the deadline: a stale one would have failed the
	// background read in the gap and closed the connection.
	time.Sleep(250 * time.Millisecond)
	fetch("second GET on the same conn")
}
