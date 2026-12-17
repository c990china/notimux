package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
)

// Secret-at-rest encryption for adapter-owned ingestion configs
// (ROADMAP.md §8). HMAC secrets must be recoverable — verification needs
// the actual bytes — so encryption, never hashing, is the only option.
// AES-256-GCM; the key comes from NOTIMUX_SECRET_KEY or a key file, and
// the SaaS path can later bind the same mechanism to a KMS.

// encPrefix versions the ciphertext format so a future rotation of the
// scheme stays migratable.
const encPrefix = "enc1:"

// Option configures OpenSQLite.
type Option func(*openOptions) error

type openOptions struct {
	secretKey []byte
}

// WithSecretKey encrypts ingestion configs with the given 32-byte
// AES-256 key.
func WithSecretKey(key []byte) Option {
	return func(o *openOptions) error {
		if len(key) != 32 {
			return fmt.Errorf("store: secret key must be 32 bytes, got %d", len(key))
		}
		o.secretKey = key
		return nil
	}
}

// WithSecretKeyFile loads the AES key from path, creating it (32 random
// bytes, base64 text, 0600) on first use.
func WithSecretKeyFile(path string) Option {
	return func(o *openOptions) error {
		key, err := loadOrCreateKey(path)
		if err != nil {
			return err
		}
		o.secretKey = key
		return nil
	}
}

func loadOrCreateKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err == nil {
		key, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if decErr != nil || len(key) != 32 {
			return nil, fmt.Errorf("store: invalid key file %s: want base64 of 32 bytes", path)
		}
		return key, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("store: read key file: %w", err)
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	encoded := base64.StdEncoding.EncodeToString(key) + "\n"
	if err := os.WriteFile(path, []byte(encoded), 0o600); err != nil {
		return nil, fmt.Errorf("store: write key file: %w", err)
	}
	return key, nil
}

// newGCM builds the AEAD from a key.
func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// sealConfig encrypts plaintext into the versioned storage format.
func sealConfig(gcm cipher.AEAD, plaintext []byte) (string, error) {
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, nonce, plaintext, nil)
	return encPrefix + base64.StdEncoding.EncodeToString(append(nonce, sealed...)), nil
}

// openConfig decrypts the storage format. Rows stored before encryption
// was enabled (no prefix) pass through unchanged — the tolerant legacy
// path for existing deployments.
func openConfig(gcm cipher.AEAD, stored string) ([]byte, error) {
	if !strings.HasPrefix(stored, encPrefix) {
		return []byte(stored), nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, encPrefix))
	if err != nil {
		return nil, fmt.Errorf("store: decode sealed config: %w", err)
	}
	ns := gcm.NonceSize()
	if len(raw) < ns+1 {
		return nil, errors.New("store: sealed config too short")
	}
	plaintext, err := gcm.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return nil, fmt.Errorf("store: decrypt config: %w", err)
	}
	return plaintext, nil
}

// secretFingerprint derives the deterministic equality token for a
// plaintext webhook secret — the rotation detector. The seal cannot
// serve: sealConfig's random GCM nonce makes two seals of one secret
// differ, so a ciphertext comparison reads every upsert as a rotation
// and wipes prev_secret mid-grace (issue #10). An unkeyed digest is not
// an option either: the secret is consumer-chosen and may be weak, so
// the token is an HMAC under the store's key — a DB-only attacker learns
// nothing. Without a key the secret is already stored in cleartext, so
// the plaintext itself is the token and comparisons behave as they
// always did.
func (s *Store) secretFingerprint(secret string) string {
	if s.gcm == nil {
		return secret
	}
	mac := hmac.New(sha256.New, s.macKey)
	mac.Write([]byte(secret))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}
