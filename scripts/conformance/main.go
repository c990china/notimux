// Command conformance is notimux's harness for the official SEP-3415
// conformance suites (modelcontextprotocol/conformance#521, run against
// a build of panyam/mcpconformance branch feat/events-conformance-suite).
//
// Three modes, one binary:
//
//	setup — registers a throwaway account and a github stream over the
//	        REST surface, prints the shell-evaluable TOKEN/STREAM/SECRET.
//	proxy  — the adapter the runner needs (conformance#453: it cannot
//	        send bearer tokens): injects Authorization on every request,
//	        and enriches events/list descriptors' inputSchema with an
//	        `examples` entry for the `stream` argument, so the runner's
//	        minimalArguments can construct valid arguments — our stream
//	        IDs are unguessable BY DESIGN, and the suite declines to
//	        guess a required property that offers no example. SSE
//	        responses stream through untouched.
//	seed   — fires signed webhook deliveries on an interval while the
//	        poll and push scenarios watch for a real occurrence.
//
// The proxy is conformance tooling, not product: the schema enrichment
// belongs here (a real server must not publish a tenant's stream ID in
// a shared catalog), and the auth injection stands in for the runner's
// missing header support. See scripts/conformance/run.sh for the flow.
package main

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "setup":
		setup(os.Args[2:])
	case "proxy":
		proxy(os.Args[2:])
	case "seed":
		seed(os.Args[2:])
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: conformance setup|proxy|seed [flags]")
	os.Exit(2)
}

// --- setup -----------------------------------------------------------------

func setup(args []string) {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	base := fs.String("base", "http://127.0.0.1:8098", "notimux base URL")
	if err := fs.Parse(args); err != nil {
		usage()
	}

	post := func(path string, body any, token string) map[string]any {
		data, _ := json.Marshal(body)
		req, err := http.NewRequest(http.MethodPost, *base+path, bytes.NewReader(data))
		if err != nil {
			fatal("request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			fatal("post %s: %v", path, err)
		}
		defer resp.Body.Close()
		out := map[string]any{}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			fatal("decode %s: %v", path, err)
		}
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
			fatal("post %s: status %d: %v", path, resp.StatusCode, out)
		}
		return out
	}

	agent := post("/v1/agents", map[string]string{"name": "conformance-runner"}, "")
	token, _ := agent["token"].(string)
	if token == "" {
		fatal("register returned no token: %v", agent)
	}
	agentID, _ := agent["agent_id"].(string)
	if agentID == "" {
		fatal("register returned no agent_id: %v", agent)
	}
	stream := post("/v1/streams", map[string]string{"name": "conformance stream", "source": "github"}, token)
	inner, _ := stream["stream"].(map[string]any)
	streamID, _ := inner["stream_id"].(string)
	secret, _ := stream["secret"].(string)
	if streamID == "" || secret == "" {
		fatal("stream create incomplete: %v", stream)
	}

	// Shell-evaluable output. AGENT_ID rides along for the harness's
	// operator allowlist (#23): run.sh restarts the throwaway server
	// with it in NOTIMUX_CONFORMANCE_OPERATORS, so the suite's fixture
	// rows grade against a control that still works. The harness's own
	// throwaway account is the only new operator; a real server needs
	// an explicit id at boot.
	fmt.Printf("TOKEN=%q\nSTREAM=%q\nSECRET=%q\nAGENT_ID=%q\n", token, streamID, secret, agentID)
}

// --- proxy -----------------------------------------------------------------

func proxy(args []string) {
	fs := flag.NewFlagSet("proxy", flag.ExitOnError)
	upstream := fs.String("upstream", "http://127.0.0.1:8098", "notimux base URL")
	addr := fs.String("addr", "127.0.0.1:9099", "listen address")
	token := fs.String("token", "", "bearer token injected on every request")
	stream := fs.String("stream", "", "stream ID published as the inputSchema example")
	if err := fs.Parse(args); err != nil {
		usage()
	}
	if *token == "" || *stream == "" {
		fatal("proxy needs -token and -stream")
	}

	target, err := url.Parse(*upstream)
	if err != nil {
		fatal("upstream: %v", err)
	}
	rp := httputil.NewSingleHostReverseProxy(target)
	// Compose with the stock director (it rewrites the URL); replacing
	// it wholesale would send the proxy at itself.
	rewrite := rp.Director
	rp.Director = func(r *http.Request) {
		rewrite(r)
		r.Header.Set("Authorization", "Bearer "+*token)
	}
	rp.ModifyResponse = func(resp *http.Response) error {
		if resp.StatusCode != http.StatusOK {
			return nil
		}
		switch ct := resp.Header.Get("Content-Type"); {
		case strings.HasPrefix(ct, "text/event-stream"):
			// The 2026-07-28 wire frames every POST response as SSE —
			// including plain results like events/list.
			return modifySSEResponse(resp, *stream)
		case strings.HasPrefix(ct, "application/json"):
			body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
			_ = resp.Body.Close()
			respondWith := func(data []byte) {
				resp.Body = io.NopCloser(bytes.NewReader(data))
				resp.ContentLength = int64(len(data))
				resp.Header.Set("Content-Length", strconv.Itoa(len(data)))
			}
			if err != nil {
				respondWith(body)
				return nil
			}
			out, _ := enrichListExamples(body, *stream)
			respondWith(out)
			return nil
		}
		return nil
	}

	fmt.Fprintf(os.Stderr, "conformance proxy: %s -> %s (auth injected, catalog examples=%s)\n", *addr, *upstream, *stream)
	fatal("serve: %v", http.ListenAndServe(*addr, rp))
}

// modifySSEResponse peeks the FIRST frame of an SSE response. If it is
// an events/list result, the frame is enriched (the stream example) and
// the rest streams through; anything else — an active notification, an
// event frame, a heartbeat — passes through untouched with the peeked
// bytes prepended, so long-lived streams never stall.
func modifySSEResponse(resp *http.Response, streamID string) error {
	br := bufio.NewReader(resp.Body)
	passthrough := func(frame []byte) {
		resp.Body = readCloser{io.MultiReader(bytes.NewReader(frame), br), resp.Body}
	}

	var frame bytes.Buffer
	for {
		line, err := br.ReadString('\n')
		frame.WriteString(line)
		if frame.Len() > 1<<20 {
			passthrough(frame.Bytes()) // runaway frame; not ours to touch
			return nil
		}
		if err != nil {
			if err != io.EOF {
				passthrough(frame.Bytes())
				return nil
			}
			break
		}
		if line == "\n" || line == "\r\n" {
			break // end of the first frame
		}
	}

	raw := frame.Bytes()
	event, payload, ok := parseSSEFrame(raw)
	if !ok {
		passthrough(raw)
		return nil
	}
	enriched, changed := enrichListExamples(payload, streamID)
	if !changed {
		passthrough(raw)
		return nil
	}
	rebuilt := formatSSEFrame(event, enriched)
	resp.Body = readCloser{io.MultiReader(bytes.NewReader(rebuilt), br), resp.Body}
	return nil
}

// readCloser pairs a rebuilt reader with the original body's Close.
type readCloser struct {
	io.Reader
	origin io.ReadCloser
}

func (c readCloser) Close() error { return c.origin.Close() }

// parseSSEFrame extracts (event, data-payload) from one SSE frame.
func parseSSEFrame(frame []byte) (string, []byte, bool) {
	event := "message"
	var data bytes.Buffer
	for _, line := range bytes.Split(frame, []byte("\n")) {
		trimmed := bytes.TrimSuffix(line, []byte("\r"))
		switch {
		case bytes.HasPrefix(trimmed, []byte("event:")):
			event = string(bytes.TrimSpace(bytes.TrimPrefix(trimmed, []byte("event:"))))
		case bytes.HasPrefix(trimmed, []byte("data:")):
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.Write(bytes.TrimPrefix(trimmed, []byte("data:")))
		}
	}
	payload := bytes.TrimSpace(data.Bytes())
	if len(payload) == 0 {
		return "", nil, false
	}
	return event, payload, true
}

// formatSSEFrame rebuilds one SSE frame in the wire's shape.
func formatSSEFrame(event string, payload []byte) []byte {
	var out bytes.Buffer
	fmt.Fprintf(&out, "event: %s\ndata: %s\n\n", event, payload)
	return out.Bytes()
}

// enrichListExamples returns the body with `examples: [streamID]` set
// on every events/list descriptor's `stream` property that lacks one —
// in place, via a generic tree walk. The runner's minimalArguments
// reads schema examples to construct required arguments; our stream IDs
// are unguessable by design, so the example is the harness's answer,
// never the server's (a real catalog must not publish a tenant's
// stream ID).
func enrichListExamples(body []byte, streamID string) ([]byte, bool) {
	var tree any
	if err := json.Unmarshal(body, &tree); err != nil {
		return body, false
	}
	root, ok := tree.(map[string]any)
	if !ok {
		return body, false
	}
	result, ok := root["result"].(map[string]any)
	if !ok {
		return body, false
	}
	events, ok := result["events"].([]any)
	if !ok {
		return body, false
	}
	changed := false
	for _, e := range events {
		ev, ok := e.(map[string]any)
		if !ok {
			continue
		}
		schema, ok := ev["inputSchema"].(map[string]any)
		if !ok {
			continue
		}
		props, ok := schema["properties"].(map[string]any)
		if !ok {
			continue
		}
		prop, ok := props["stream"].(map[string]any)
		if !ok {
			continue
		}
		if _, has := prop["examples"]; has {
			continue
		}
		prop["examples"] = []string{streamID}
		changed = true
	}
	if !changed {
		return body, false
	}
	out, err := json.Marshal(tree)
	if err != nil {
		return body, false
	}
	return out, true
}

// --- seed ------------------------------------------------------------------

func seed(args []string) {
	fs := flag.NewFlagSet("seed", flag.ExitOnError)
	base := fs.String("base", "http://127.0.0.1:8098", "notimux base URL")
	stream := fs.String("stream", "", "target stream ID")
	secret := fs.String("secret", "", "the stream's github HMAC secret")
	count := fs.Int("count", 40, "how many deliveries to fire")
	interval := fs.Duration("interval", time.Second, "between deliveries")
	if err := fs.Parse(args); err != nil {
		usage()
	}
	if *stream == "" || *secret == "" {
		fatal("seed needs -stream and -secret")
	}

	for i := 0; i < *count; i++ {
		guid := fmt.Sprintf("conformance-seed-%d-%s", i, randHex(8))
		body := []byte(fmt.Sprintf(`{"zen":"conformance seed %d","pusher":{"name":"conformance"},"repository":{"name":"notimux"},"after":"%s"}`, i, guid))
		mac := hmac.New(sha256.New, []byte(*secret))
		mac.Write(body)
		sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		req, err := http.NewRequest(http.MethodPost, *base+"/hooks/"+*stream, bytes.NewReader(body))
		if err != nil {
			fatal("request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Hub-Signature-256", sig)
		req.Header.Set("X-GitHub-Event", "push")
		req.Header.Set("X-GitHub-Delivery", guid)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			fatal("deliver: %v", err)
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			fatal("seed %d: status %d: %s", i, resp.StatusCode, respBody)
		}
		if i == 0 {
			fmt.Fprintf(os.Stderr, "conformance seed: first delivery accepted\n")
		}
		time.Sleep(*interval)
	}
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func fatal(f string, args ...any) {
	fmt.Fprintf(os.Stderr, "FAIL "+f+"\n", args...)
	os.Exit(1)
}
