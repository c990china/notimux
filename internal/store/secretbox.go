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
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"time"
)

// Secret-at-rest encryption for adapter-owned ingestion configs
// (ROADMAP.md §8). HMAC secrets must be recoverable — verification needs
// the actual bytes — so encryption, never hashing, is the only option.
// AES-256-GCM; the key comes from NOTIMUX_SECRET_KEY or a key file, and
// the SaaS path can later bind the same mechanism to a KMS.

// The storage prefix versions the ciphertext format so a rotation of
// the scheme stays migratable. enc1 predates row binding (nil AAD) and
// is re-sealed to enc2 on read; enc2 binds the blob to its row
// identity (issue #24), so a copy onto another row does not open.
const (
	encPrefix  = "enc1:"
	enc2Prefix = "enc2:"
)

// isSealed reports whether stored carries one of the sealed prefixes.
func isSealed(stored string) bool {
	return strings.HasPrefix(stored, encPrefix) || strings.HasPrefix(stored, enc2Prefix)
}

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
// bytes, base64 text, 0600) on first use. The create is exclusive —
// simultaneous first starts converge on one key — and a symlink at
// path is refused, not followed.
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

// keyFileLen is the exact size of a stored key file: base64 of 32
// bytes (44 characters) plus a trailing newline.
const keyFileLen = 45

// loadOrCreateKey returns the 32-byte key stored at path, creating the
// file on first use. Both the read and the create pass O_NOFOLLOW, so
// a symlink planted at path is refused instead of followed; O_EXCL
// makes the create atomic, so two simultaneous first starts converge
// on the winner's key rather than clobbering each other. O_NOFOLLOW is
// deliberately non-portable: it does not exist on GOOS=windows, which
// is not a supported server target.
func loadOrCreateKey(path string) ([]byte, error) {
	b, err := readStableKeyFile(path)
	if err == nil {
		return decodeKeyFile(path, b)
	}
	if errors.Is(err, syscall.ELOOP) {
		return nil, fmt.Errorf("store: key file %s is a symlink", path)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("store: read key file: %w", err)
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	encoded := base64.StdEncoding.EncodeToString(key) + "\n"
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) || errors.Is(err, syscall.ELOOP) {
			// Lost the create race to another first start (or the
			// name is a symlink — some platforms report that as
			// EEXIST under O_EXCL). Never clobber: read what is
			// actually there.
			return keyFromRacedCreate(path)
		}
		return nil, fmt.Errorf("store: write key file: %w", err)
	}
	if _, err := f.Write([]byte(encoded)); err != nil {
		_ = f.Close()
		// The partial file stays: it is the operator-visible
		// evidence, and the next start refuses it as garbage rather
		// than silently replacing secrets.
		return nil, fmt.Errorf("store: write key file: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("store: write key file: %w", err)
	}
	return key, nil
}

// decodeKeyFile turns key file bytes into the 32-byte key.
func decodeKeyFile(path string, b []byte) ([]byte, error) {
	key, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if decErr != nil || len(key) != 32 {
		return nil, fmt.Errorf("store: invalid key file %s: want base64 of 32 bytes", path)
	}
	return key, nil
}

// readKeyFile reads the key file without following a symlink at its
// final component.
func readKeyFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// readStableKeyFile reads the key file without following a symlink at
// its final component. A file shorter than a full encoding is either
// garbage or a concurrent creator mid-write (its exclusive create won,
// its write has not landed yet) — the short view is retried briefly so
// the mid-write case resolves, and garbage merely delays the refusal
// by the window.
func readStableKeyFile(path string) ([]byte, error) {
	deadline := time.Now().Add(200 * time.Millisecond)
	for {
		b, err := readKeyFile(path)
		if err != nil {
			return nil, err
		}
		if len(b) >= keyFileLen || !time.Now().Before(deadline) {
			return b, nil
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// keyFromRacedCreate resolves a lost exclusive create: the file was
// created between the read and the create, or the name is a symlink.
// Read what is actually there — never clobber it.
func keyFromRacedCreate(path string) ([]byte, error) {
	b, err := readStableKeyFile(path)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("store: key file %s is a symlink", path)
		}
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("store: key file %s was removed during startup; retry", path)
		}
		return nil, fmt.Errorf("store: read key file: %w", err)
	}
	return decodeKeyFile(path, b)
}

// newGCM builds the AEAD from a key.
func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// sealConfig encrypts plaintext into the versioned storage format,
// bound to aad — the row identity (stream id or subscription id) that
// pins the blob to its row (issue #24). The id namespaces are
// prefix-distinct (strm_…, sub_…), so a blob moved between tables can
// never open under its new row.
func sealConfig(gcm cipher.AEAD, plaintext, aad []byte) (string, error) {
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, nonce, plaintext, aad)
	return enc2Prefix + base64.StdEncoding.EncodeToString(append(nonce, sealed...)), nil
}

// openConfig decrypts the storage format under aad. Rows stored before
// encryption was enabled (no prefix) pass through unchanged — the
// tolerant legacy path for existing deployments. enc1 blobs predate row
// binding: they open the old nil-AAD way and return legacy=true so the
// caller re-seals them in place. An enc2 blob that does not open under
// aad — one copied onto another row — fails, the refusal issue #24
// asks for, indistinguishable from a wrong key.
func openConfig(gcm cipher.AEAD, stored string, aad []byte) ([]byte, bool, error) {
	bind := aad
	legacy := false
	prefix := enc2Prefix
	switch {
	case strings.HasPrefix(stored, enc2Prefix):
	case strings.HasPrefix(stored, encPrefix):
		bind, legacy, prefix = nil, true, encPrefix
	default:
		return []byte(stored), false, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, prefix))
	if err != nil {
		return nil, false, fmt.Errorf("store: decode sealed config: %w", err)
	}
	ns := gcm.NonceSize()
	if len(raw) < ns+1 {
		return nil, false, errors.New("store: sealed config too short")
	}
	plaintext, err := gcm.Open(nil, raw[:ns], raw[ns:], bind)
	if err != nil {
		return nil, false, fmt.Errorf("store: decrypt config: %w", err)
	}
	return plaintext, legacy, nil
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
