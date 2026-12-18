package config

import (
	"testing"
	"time"
)

func TestFromEnvDefaults(t *testing.T) {
	c, err := FromEnv()
	if err != nil {
		t.Fatalf("FromEnv: %v", err)
	}
	if c.Addr != ":8080" || c.BaseURL != "http://localhost:8080" || c.DBPath != "notimux.db" {
		t.Fatalf("string defaults: %+v", c)
	}
	if c.NATSURL != "" || c.JSDir != "jetstream" || c.InviteCode != "" {
		t.Fatalf("bus/invite defaults: %+v", c)
	}
	if c.MaxBodyBytes != 1<<20 {
		t.Fatalf("MaxBodyBytes = %d", c.MaxBodyBytes)
	}
	if c.RetentionAge != 7*24*time.Hour {
		t.Fatalf("RetentionAge = %v", c.RetentionAge)
	}
	if c.RetentionMaxBytes != 256<<20 {
		t.Fatalf("RetentionMaxBytes = %d", c.RetentionMaxBytes)
	}
	if c.JSMaxStoreBytes != 2048<<20 {
		t.Fatalf("JSMaxStoreBytes = %d", c.JSMaxStoreBytes)
	}
	if c.MaxStreams != 20 {
		t.Fatalf("MaxStreams = %d", c.MaxStreams)
	}
	if c.SecretKey != "" || c.SecretKeyFile != "notimux.db.key" {
		t.Fatalf("secret key defaults: %q, %q", c.SecretKey, c.SecretKeyFile)
	}
	if c.TrustedProxiesRaw != "" || c.TrustedProxies != nil {
		t.Fatalf("trusted proxies should default empty: %+v", c.TrustedProxies)
	}
	if c.ConformanceOperatorsRaw != "" || c.ConformanceOperators != nil {
		t.Fatalf("conformance operators should default empty: %+v", c.ConformanceOperators)
	}
	if !c.FeedsEnabled {
		t.Fatal("FeedsEnabled should default on — the feed is a feature, not an opt-in")
	}
}

func TestConformanceOperatorsParse(t *testing.T) {
	// Comma-separated account IDs: trimmed, empties dropped, raw kept
	// as configured. IDs are opaque — an unknown one simply never
	// matches a caller.
	t.Setenv("NOTIMUX_CONFORMANCE_OPERATORS", " acct_aaaa ,,acct_bbbb, acct_cccc ")
	c, err := FromEnv()
	if err != nil {
		t.Fatalf("FromEnv: %v", err)
	}
	want := []string{"acct_aaaa", "acct_bbbb", "acct_cccc"}
	if len(c.ConformanceOperators) != len(want) {
		t.Fatalf("operators = %v, want %v", c.ConformanceOperators, want)
	}
	for i := range want {
		if c.ConformanceOperators[i] != want[i] {
			t.Fatalf("operators = %v, want %v", c.ConformanceOperators, want)
		}
	}
	if c.ConformanceOperatorsRaw != " acct_aaaa ,,acct_bbbb, acct_cccc " {
		t.Fatalf("raw = %q, want the string as configured", c.ConformanceOperatorsRaw)
	}
}

func TestTrustedProxiesParse(t *testing.T) {
	t.Setenv("NOTIMUX_TRUSTED_PROXIES", "10.0.0.0/8, 172.17.0.1")
	c, err := FromEnv()
	if err != nil {
		t.Fatalf("FromEnv: %v", err)
	}
	if len(c.TrustedProxies) != 2 {
		t.Fatalf("trusted = %v", c.TrustedProxies)
	}
	t.Setenv("NOTIMUX_TRUSTED_PROXIES", "not-a-cidr")
	if _, err := FromEnv(); err == nil {
		t.Fatal("bad trusted proxy list should fail startup")
	}
}

func TestFromEnvOverrides(t *testing.T) {
	t.Setenv("NOTIMUX_ADDR", ":9999")
	t.Setenv("NOTIMUX_BASE_URL", "https://hooks.example.com/")
	t.Setenv("NOTIMUX_DB", "other.db")
	t.Setenv("NOTIMUX_NATS_URL", "nats://cluster:4222")
	t.Setenv("NOTIMUX_JSDIR", "jsdata")
	t.Setenv("NOTIMUX_INVITE_CODE", "sesame")
	t.Setenv("NOTIMUX_MAX_BODY_BYTES", "4096")
	t.Setenv("NOTIMUX_RETENTION_DAYS", "3")
	t.Setenv("NOTIMUX_RETENTION_MAX_MB", "8")
	t.Setenv("NOTIMUX_JS_MAX_STORE_MB", "64")
	t.Setenv("NOTIMUX_SECRET_KEY", "aGVsbG8=")
	t.Setenv("NOTIMUX_SECRET_KEY_FILE", "/keys/notimux.key")
	t.Setenv("NOTIMUX_FEEDS_ENABLED", "false")

	c, err := FromEnv()
	if err != nil {
		t.Fatalf("FromEnv: %v", err)
	}
	if c.Addr != ":9999" {
		t.Fatalf("Addr = %q", c.Addr)
	}
	// The defense-in-depth switch: feeds can be removed entirely.
	if c.FeedsEnabled {
		t.Fatal("FEEDS_ENABLED=false should disable feeds")
	}
	// A trailing slash is trimmed so webhook URL joining stays clean.
	if c.BaseURL != "https://hooks.example.com" {
		t.Fatalf("BaseURL = %q", c.BaseURL)
	}
	if c.DBPath != "other.db" || c.NATSURL != "nats://cluster:4222" || c.JSDir != "jsdata" {
		t.Fatalf("overrides: %+v", c)
	}
	if c.InviteCode != "sesame" {
		t.Fatalf("InviteCode = %q", c.InviteCode)
	}
	if c.MaxBodyBytes != 4096 {
		t.Fatalf("MaxBodyBytes = %d", c.MaxBodyBytes)
	}
	if c.RetentionAge != 3*24*time.Hour {
		t.Fatalf("RetentionAge = %v", c.RetentionAge)
	}
	if c.RetentionMaxBytes != 8<<20 {
		t.Fatalf("RetentionMaxBytes = %d", c.RetentionMaxBytes)
	}
	if c.JSMaxStoreBytes != 64<<20 {
		t.Fatalf("JSMaxStoreBytes = %d", c.JSMaxStoreBytes)
	}
}

func TestFromEnvValidation(t *testing.T) {
	t.Setenv("NOTIMUX_MAX_BODY_BYTES", "0")
	if _, err := FromEnv(); err == nil {
		t.Fatal("MAX_BODY_BYTES=0 should error")
	}

	t.Setenv("NOTIMUX_MAX_BODY_BYTES", "4096")
	t.Setenv("NOTIMUX_RETENTION_DAYS", "bogus")
	if _, err := FromEnv(); err == nil {
		t.Fatal("non-numeric RETENTION_DAYS should error")
	}

	t.Setenv("NOTIMUX_RETENTION_DAYS", "3")
	t.Setenv("NOTIMUX_JS_MAX_STORE_MB", "-1")
	if _, err := FromEnv(); err == nil {
		t.Fatal("negative JS_MAX_STORE_MB should error")
	}

	t.Setenv("NOTIMUX_JS_MAX_STORE_MB", "64")
	t.Setenv("NOTIMUX_FEEDS_ENABLED", "bogus")
	if _, err := FromEnv(); err == nil {
		t.Fatal("non-boolean FEEDS_ENABLED should error")
	}
}
