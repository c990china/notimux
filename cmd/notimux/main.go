// Command notimux runs the notification muxer.
//
// Usage:
//
//	notimux [serve] [flags]   run the server (default command)
//	notimux version           print the version
//
// Flags override NOTIMUX_* environment variables (see internal/config).
package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/typograph/notimux/internal/api"
	"github.com/typograph/notimux/internal/bus"
	"github.com/typograph/notimux/internal/config"
	notimuxmcp "github.com/typograph/notimux/internal/consumers/mcp"
	"github.com/typograph/notimux/internal/consumers/rss"
	"github.com/typograph/notimux/internal/ingest"
	"github.com/typograph/notimux/internal/lifecycle"
	"github.com/typograph/notimux/internal/peer"
	"github.com/typograph/notimux/internal/store"
	"github.com/typograph/notimux/internal/streams"
)

// version is set at build time via -ldflags "-X main.version=...".
var version = "dev"

// openStore opens the metadata store with secret-at-rest encryption
// wired: an explicit NOTIMUX_SECRET_KEY (base64, 32 bytes) or the
// auto-generated key file (ROADMAP.md §8, SECURITY.md).
func openStore(ctx context.Context, cfg config.Config) (*store.Store, error) {
	if cfg.SecretKey != "" {
		key, err := base64.StdEncoding.DecodeString(cfg.SecretKey)
		if err != nil || len(key) != 32 {
			return nil, fmt.Errorf("NOTIMUX_SECRET_KEY must be base64 of 32 bytes")
		}
		return store.OpenSQLite(ctx, cfg.DBPath, store.WithSecretKey(key))
	}
	return store.OpenSQLite(ctx, cfg.DBPath, store.WithSecretKeyFile(cfg.SecretKeyFile))
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "serve":
			if err := serve(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "notimux:", err)
				os.Exit(1)
			}
			return
		case "version":
			fmt.Printf("notimux %s\n", version)
			return
		default:
			fmt.Fprintf(os.Stderr, "notimux: unknown command %q\n\n", os.Args[1])
			usage()
			os.Exit(2)
		}
	}
	if err := serve(nil); err != nil {
		fmt.Fprintln(os.Stderr, "notimux:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage:
  notimux [serve] [flags]   run the server (default command)
  notimux version           print the version

flags override NOTIMUX_* environment variables.
`)
}

func serve(args []string) error {
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}

	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", cfg.Addr, "HTTP listen address")
	baseURL := fs.String("base-url", cfg.BaseURL, "externally reachable base URL (used to build webhook URLs)")
	dbPath := fs.String("db", cfg.DBPath, "SQLite database file")
	natsURL := fs.String("nats-url", cfg.NATSURL, "external NATS URL; empty runs an embedded server")
	jsDir := fs.String("jsdir", cfg.JSDir, "embedded JetStream storage directory")
	secretKeyFile := fs.String("secret-key-file", cfg.SecretKeyFile, "AES-256-GCM key file for stored secrets (auto-generated, 0600 on first start); the default follows NOTIMUX_SECRET_KEY_FILE, else the env DB name — deliberately not the --db flag's path (issue #7): pin it when --db moves, and verify key_file at startup")
	invite := fs.String("invite-code", cfg.InviteCode, "registration invite code; empty means open registration")
	feeds := fs.Bool("feeds", cfg.FeedsEnabled, "serve per-stream RSS feeds at /feeds/{id}.rss (default on)")
	maxPushStreams := fs.Int64("max-push-streams", cfg.MaxPushStreams, "concurrent events/stream cap per principal — a runaway guard far above honest use (default 64, minimum 3)")
	maxSubscriptions := fs.Int64("max-subscriptions", cfg.MaxWebhookSubscriptions, "webhook subscriptions per account — a runaway guard; refreshes are never refused (default 64, 0 means unlimited)")
	conformance := fs.Bool("conformance-controls", cfg.ConformanceControls, "register events_conformance_* fixture tools (conformance instances only, never production)")
	conformanceOperators := fs.String("conformance-operators", cfg.ConformanceOperatorsRaw, "comma-separated account IDs allowed to call events_conformance_subscribe_as when conformance controls are on; empty refuses all (conformance instances only)")
	trustedProxies := fs.String("trusted-proxies", cfg.TrustedProxiesRaw, "comma-separated CIDRs or IPs of reverse proxies allowed to set X-Forwarded-For; empty ignores the header")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// A positional argument here is a silent no-op waiting to happen —
	// `./notimux serve 127.0.0.1:8888` would otherwise bind the default
	// port without a word (issue #2, found the hard way in the OpenCode
	// manual test). Fail loudly with a hint.
	if fs.NArg() > 0 {
		return fmt.Errorf("unknown argument %q — did you mean --addr?", fs.Arg(0))
	}
	cfg.Addr, cfg.BaseURL, cfg.DBPath = *addr, *baseURL, *dbPath
	// --db does NOT re-point the key (issue #7): the default stays
	// env-derived for compatibility, so the flag is where the key's
	// location is pinned — the deploy image passes it beside --db.
	cfg.SecretKeyFile = *secretKeyFile
	cfg.NATSURL, cfg.JSDir, cfg.InviteCode = *natsURL, *jsDir, *invite
	cfg.FeedsEnabled = *feeds
	cfg.MaxPushStreams = *maxPushStreams
	cfg.MaxWebhookSubscriptions = *maxSubscriptions
	cfg.ConformanceControls = *conformance
	if *conformanceOperators != cfg.ConformanceOperatorsRaw {
		cfg.ConformanceOperatorsRaw = *conformanceOperators
		cfg.ConformanceOperators = config.ParseAccountIDs(*conformanceOperators)
	}
	if *trustedProxies != cfg.TrustedProxiesRaw {
		parsed, err := peer.ParseList(*trustedProxies)
		if err != nil {
			return fmt.Errorf("--trusted-proxies: %w", err)
		}
		cfg.TrustedProxiesRaw = *trustedProxies
		cfg.TrustedProxies = parsed
	}
	if cfg.MaxPushStreams < 3 {
		return fmt.Errorf("--max-push-streams must be at least 3 (the spec requires three concurrent streams on one type to stay open)")
	}
	if cfg.MaxWebhookSubscriptions < 0 {
		return fmt.Errorf("--max-subscriptions must not be negative (0 means unlimited)")
	}

	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	slog.SetDefault(log)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer st.Close()
	st.SetLogger(log)
	if err := st.Migrate(ctx); err != nil {
		return err
	}
	log.Info("ingest configs encrypted at rest",
		"key_source", map[bool]string{true: "env", false: "key file"}[cfg.SecretKey != ""],
		// The resolved key path, visible at startup: the practical
		// mitigation for the --db/--secret-key-file decoupling (issue
		// #7) — an operator can see exactly which file backs the
		// encryption before any secrets land in it.
		"key_file", cfg.SecretKeyFile)

	busCfg := bus.Config{
		RetentionAge:      cfg.RetentionAge,
		RetentionMaxBytes: cfg.RetentionMaxBytes,
		MaxStoreBytes:     cfg.JSMaxStoreBytes,
	}
	var b *bus.Bus
	if cfg.NATSURL == "" {
		b, err = bus.RunEmbedded(cfg.JSDir, busCfg)
		if err != nil {
			return err
		}
		log.Info("embedded NATS running", "jetstream_dir", cfg.JSDir)
	} else {
		b, err = bus.ConnectExternal(cfg.NATSURL, busCfg)
		if err != nil {
			return err
		}
		log.Info("connected to NATS", "url", cfg.NATSURL)
	}
	defer b.Close()

	// Stream management: one service behind two faces (MCP tools and
	// /v1/streams REST), over the adapter registry for ingestion
	// credentials (ROADMAP.md §7–§8).
	registry := ingest.NewRegistry(
		ingest.GitHubAdapter{},
		ingest.StripeAdapter{},
		ingest.SWHAdapter{},
		ingest.GenericAdapter{},
	)
	svc := streams.New(streams.Options{
		Store:         st,
		Log:           b,
		Registry:      registry,
		BaseURL:       cfg.BaseURL,
		MaxPerAccount: cfg.MaxStreams,
		Policy: streams.Policy{
			RetentionAge:      busCfg.RetentionAge,
			RetentionMaxBytes: busCfg.RetentionMaxBytes,
			DuplicateWindow:   busCfg.EffectiveDuplicateWindow(),
		},
		Logger: log,
	})

	// The lifecycle sweeper reconciles log storage after delete_stream
	// crash windows (ROADMAP.md §4).
	go lifecycle.Run(ctx, st, b, log, 10*time.Minute)

	// The inbound webhook endpoint (M3): verify → mint → durable append →
	// fast ack (ROADMAP.md §8).
	hooks := ingest.NewHandler(ingest.HandlerOptions{
		Store:          st,
		Log:            b,
		Registry:       registry,
		MaxBodyBytes:   cfg.MaxBodyBytes,
		Logger:         log,
		TrustedProxies: cfg.TrustedProxies,
	})
	log.Info("client IP", "trusted_proxies", len(cfg.TrustedProxies))

	// The Events extension is live in all three modes: poll (M4), push
	// (M5), and webhook-out (M6) — the bus IS the delivery queue
	// (JetStream durable pull consumers, ROADMAP §4 seam note).
	mcpSrv := notimuxmcp.New(notimuxmcp.Options{
		Streams:                 svc,
		Store:                   st,
		Log:                     b,
		Queue:                   b,
		Version:                 version,
		Logger:                  log,
		AdvertiseEvents:         true,
		MaxPushStreams:          cfg.MaxPushStreams,
		MaxWebhookSubscriptions: cfg.MaxWebhookSubscriptions,
		ConformanceControls:     cfg.ConformanceControls,
		ConformanceOperators:    cfg.ConformanceOperators,
	})
	// A conformance box that forgot the operator list should fail
	// obviously at boot, not as a mysterious suite failure (#23).
	if cfg.ConformanceControls && len(cfg.ConformanceOperators) == 0 {
		log.Warn("conformance controls are on with no operator accounts; events_conformance_subscribe_as will refuse every caller",
			"knob", "NOTIMUX_CONFORMANCE_OPERATORS")
	}
	// The webhook-out engine runs until shutdown: bounded in-process
	// goroutine, stopped by the signal context with the server.
	mcpSrv.StartDeliveryEngine(ctx)

	apiSrv := api.New(cfg, st, svc, log)
	apiSrv.SetSubscriptionRemover(b)
	apiHandler := apiSrv.Handler()
	root := http.NewServeMux()
	root.Handle("/mcp", mcpSrv.Handler())
	root.Handle("/hooks/", hooks)
	// The M7 seam proof's one registration site: the second consumer,
	// wired to the same spine the MCP consumer reads, gated by the
	// operator's defense-in-depth switch (default on).
	if cfg.FeedsEnabled {
		root.Handle("/feeds/", rss.Handler(rss.Options{Log: b}))
	}
	root.Handle("/", apiHandler)

	httpSrv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           root,
		ReadHeaderTimeout: 10 * time.Second,
		// Idle keep-alives get recycled so connection slots can't be
		// squatted indefinitely (the VPS pre-flight item).
		IdleTimeout: 120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() { errCh <- httpSrv.ListenAndServe() }()
	log.Info("notimux listening",
		"addr", cfg.Addr,
		"base_url", cfg.BaseURL,
		"version", version,
		"open_registration", cfg.InviteCode == "",
		"feeds", cfg.FeedsEnabled,
		"conformance_controls", cfg.ConformanceControls,
		"conformance_operators", len(cfg.ConformanceOperators),
	)

	select {
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		log.Info("shutting down")
		// The graceful window, then the daemon contract: long-lived SSE
		// streams never "complete", so a bounded Shutdown waits its
		// full time on them — and its DeadlineExceeded must not become
		// exit 1 (issue #4: under systemd every restart would report
		// "failed"). Close what remains; clients reconnect by design —
		// the M5 manual test verified EOF-fast reconnect with cursor
		// resume, zero loss.
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			log.Warn("graceful bound elapsed; closing remaining streams", "error", err.Error())
			_ = httpSrv.Close()
		}
		return nil
	}
	return nil
}
