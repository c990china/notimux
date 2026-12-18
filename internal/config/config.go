// Package config loads notimux runtime configuration from the environment
// (ROADMAP.md §9). Flags in cmd/notimux override these values; nothing
// else reads the environment directly.
package config

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/typograph/notimux/internal/peer"
)

// Config is the notimux runtime configuration.
type Config struct {
	// Addr is the HTTP listen address.
	Addr string

	// BaseURL is the externally reachable base of this deployment, used to
	// build the webhook URLs handed to providers (M2+).
	BaseURL string

	// DBPath is the SQLite database file.
	DBPath string

	// NATSURL connects to an external NATS cluster. Empty runs an embedded
	// nats-server in-process — no TCP surface, one binary to deploy.
	NATSURL string

	// JSDir is the JetStream storage directory for the embedded server.
	JSDir string

	// InviteCode, when non-empty, gates registration (open otherwise).
	InviteCode string

	// MaxBodyBytes caps inbound delivery bodies (M3).
	MaxBodyBytes int64

	// RetentionAge bounds how long a stream's envelopes are retained.
	RetentionAge time.Duration

	// RetentionMaxBytes bounds a single stream's log size.
	RetentionMaxBytes int64

	// JSMaxStoreBytes caps the embedded server's total JetStream store
	// (ROADMAP.md §4), so self-host disk is structurally bounded:
	// per-stream ceilings bound each stream, and stream caps bound the
	// count. Zero/absent means the default.
	JSMaxStoreBytes int64

	// MaxStreams caps streams per account (ROADMAP.md §7). Default 20.
	MaxStreams int64

	// SecretKey (base64, 32 bytes) encrypts ingestion configs at rest
	// (ROADMAP.md §8). Overrides SecretKeyFile.
	SecretKey string
	// SecretKeyFile holds the AES key; auto-generated (0600) on first
	// use. Defaults to DBPath + ".key".
	SecretKeyFile string

	// FeedsEnabled serves per-stream RSS feeds at /feeds/{id}.rss
	// (M7, ROADMAP §7). Default on; false removes the surface
	// entirely — the route is never registered.
	FeedsEnabled bool

	// MaxPushStreams caps concurrent events/stream requests per
	// principal (M7, ROADMAP §7) — a runaway guard, NOT a quota:
	// the spec exempts events/stream from general concurrency caps,
	// so the default sits far above any honest client (agents watch
	// a handful; the M7 measurements put idle streams at ~350/core).
	// Default 64.
	MaxPushStreams int64

	// MaxWebhookSubscriptions caps webhook subscriptions per account
	// (issue #13): each active row is a JetStream consumer, so an
	// uncapped registry is a runaway resource on a shared instance.
	// A runaway guard, not accounting — refreshes of existing keys are
	// never refused, only first subscribes. Default 64; zero means
	// unlimited.
	MaxWebhookSubscriptions int64

	// ConformanceControls registers the events_conformance_* fixture
	// tools the official SEP-3415 suite probes for. Never enable in
	// production.
	ConformanceControls bool

	// MaxAccounts is a global account-creation ceiling. Zero means
	// unlimited. For an invite-gated friends instance this is
	// belt-and-suspenders: even a leaked invite code cannot mint
	// unbounded accounts.
	MaxAccounts int64

	// TrustedProxiesRaw is the comma-separated list as configured.
	// TrustedProxies is that list parsed. Empty means X-Forwarded-For
	// is ignored and the limiter sees the TCP peer.
	TrustedProxiesRaw string
	TrustedProxies    []netip.Prefix

	// ConformanceOperatorsRaw is the comma-separated account-ID list
	// as configured. ConformanceOperators is that list parsed: the
	// accounts allowed to call events_conformance_subscribe_as while
	// ConformanceControls is on. Empty refuses every caller — the
	// fixture mint is operator-only (#23), so the tool cannot stand in
	// for the invite gate and the account ceiling. IDs, not names:
	// names are not unique; IDs are exact.
	ConformanceOperatorsRaw string
	ConformanceOperators    []string
}

// FromEnv loads configuration from NOTIMUX_* environment variables,
// applying defaults for anything unset.
func FromEnv() (Config, error) {
	retentionDays, err := envInt64("RETENTION_DAYS", 7)
	if err != nil {
		return Config{}, err
	}
	retentionMaxMB, err := envInt64("RETENTION_MAX_MB", 256)
	if err != nil {
		return Config{}, err
	}
	maxBodyBytes, err := envInt64("MAX_BODY_BYTES", 1<<20)
	if err != nil {
		return Config{}, err
	}
	jsMaxStoreMB, err := envInt64("JS_MAX_STORE_MB", 2048)
	if err != nil {
		return Config{}, err
	}
	maxStreams, err := envInt64("MAX_STREAMS", 20)
	if err != nil {
		return Config{}, err
	}
	feedsEnabled, err := envBool("FEEDS_ENABLED", true)
	if err != nil {
		return Config{}, err
	}
	maxPushStreams, err := envInt64("MAX_PUSH_STREAMS", 64)
	if err != nil {
		return Config{}, err
	}
	if maxPushStreams < 3 {
		return Config{}, fmt.Errorf("config: NOTIMUX_MAX_PUSH_STREAMS must be at least 3 (the spec requires three concurrent streams on one type to stay open)")
	}
	maxSubscriptions, err := envInt64("MAX_SUBSCRIPTIONS", 64)
	if err != nil {
		return Config{}, err
	}
	if maxSubscriptions < 0 {
		return Config{}, fmt.Errorf("config: NOTIMUX_MAX_SUBSCRIPTIONS must not be negative (0 means unlimited)")
	}
	conformanceControls, err := envBool("CONFORMANCE_CONTROLS", false)
	if err != nil {
		return Config{}, err
	}
	maxAccounts, err := envInt64("MAX_ACCOUNTS", 0)
	if err != nil {
		return Config{}, err
	}
	trustedRaw := env("TRUSTED_PROXIES", "")
	trusted, err := peer.ParseList(trustedRaw)
	if err != nil {
		return Config{}, fmt.Errorf("config: NOTIMUX_TRUSTED_PROXIES: %w", err)
	}
	operatorsRaw := env("CONFORMANCE_OPERATORS", "")

	c := Config{
		Addr:                    env("ADDR", ":8080"),
		BaseURL:                 strings.TrimRight(env("BASE_URL", "http://localhost:8080"), "/"),
		DBPath:                  env("DB", "notimux.db"),
		NATSURL:                 env("NATS_URL", ""),
		JSDir:                   env("JSDIR", "jetstream"),
		InviteCode:              env("INVITE_CODE", ""),
		MaxBodyBytes:            maxBodyBytes,
		RetentionAge:            time.Duration(retentionDays*24) * time.Hour,
		RetentionMaxBytes:       retentionMaxMB << 20,
		JSMaxStoreBytes:         jsMaxStoreMB << 20,
		MaxStreams:              maxStreams,
		SecretKey:               env("SECRET_KEY", ""),
		SecretKeyFile:           env("SECRET_KEY_FILE", env("DB", "notimux.db")+".key"),
		FeedsEnabled:            feedsEnabled,
		MaxPushStreams:          maxPushStreams,
		MaxWebhookSubscriptions: maxSubscriptions,
		ConformanceControls:     conformanceControls,
		MaxAccounts:             maxAccounts,
		TrustedProxiesRaw:       trustedRaw,
		TrustedProxies:          trusted,
		ConformanceOperatorsRaw: operatorsRaw,
		ConformanceOperators:    ParseAccountIDs(operatorsRaw),
	}

	if maxBodyBytes <= 0 {
		return Config{}, fmt.Errorf("config: NOTIMUX_MAX_BODY_BYTES must be positive")
	}
	if retentionDays <= 0 {
		return Config{}, fmt.Errorf("config: NOTIMUX_RETENTION_DAYS must be positive")
	}
	if retentionMaxMB <= 0 {
		return Config{}, fmt.Errorf("config: NOTIMUX_RETENTION_MAX_MB must be positive")
	}
	if jsMaxStoreMB <= 0 {
		return Config{}, fmt.Errorf("config: NOTIMUX_JS_MAX_STORE_MB must be positive")
	}
	if maxStreams <= 0 {
		return Config{}, fmt.Errorf("config: NOTIMUX_MAX_STREAMS must be positive")
	}
	return c, nil
}

// env returns the NOTIMUX_<key> environment value, or def when unset or
// empty.
func env(key, def string) string {
	if v, ok := os.LookupEnv("NOTIMUX_" + key); ok && v != "" {
		return v
	}
	return def
}

// envInt64 parses a NOTIMUX_<key> integer value, or def when unset.
func envInt64(key string, def int64) (int64, error) {
	v, ok := os.LookupEnv("NOTIMUX_" + key)
	if !ok || v == "" {
		return def, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("config: NOTIMUX_%s: %w", key, err)
	}
	return n, nil
}

// envBool parses a NOTIMUX_<key> boolean value, or def when unset.
func envBool(key string, def bool) (bool, error) {
	v, ok := os.LookupEnv("NOTIMUX_" + key)
	if !ok || v == "" {
		return def, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("config: NOTIMUX_%s: %w", key, err)
	}
	return b, nil
}

// ParseAccountIDs splits a comma-separated account-ID list the way
// NOTIMUX_CONFORMANCE_OPERATORS is configured: whitespace around
// entries is trimmed and empty entries are dropped. No other
// validation — an unknown ID simply never matches a caller, and the
// boot log covers the forgot-the-knob case.
func ParseAccountIDs(raw string) []string {
	var ids []string
	for _, v := range strings.Split(raw, ",") {
		if v = strings.TrimSpace(v); v != "" {
			ids = append(ids, v)
		}
	}
	return ids
}
