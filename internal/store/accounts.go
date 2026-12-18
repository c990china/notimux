package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/typograph/notimux/internal/auth"
	"github.com/typograph/notimux/internal/core"
)

// ErrNotFound reports that a referenced row does not exist (or does not
// belong to the calling account — callers intentionally cannot tell the
// difference).
var ErrNotFound = errors.New("store: not found")

// ErrAccountLimit reports that the global account ceiling
// (NOTIMUX_MAX_ACCOUNTS) refused the insert.
var ErrAccountLimit = errors.New("store: account limit reached")

// CreateAccount inserts a new account with the given name and returns it.
func (s *Store) CreateAccount(ctx context.Context, name string) (core.Account, error) {
	id, err := auth.NewID("acct")
	if err != nil {
		return core.Account{}, err
	}
	now := time.Now().UTC()
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO accounts (id, name, created_at) VALUES (?, ?, ?)`,
		id, name, formatTime(now),
	); err != nil {
		return core.Account{}, fmt.Errorf("store: create account: %w", err)
	}
	return core.Account{ID: id, Name: name, CreatedAt: now}, nil
}

// AccountByTokenHash resolves a non-revoked token to its account and
// records token usage. It implements auth.Resolver; auth failures are
// reported as auth.ErrUnauthorized.
func (s *Store) AccountByTokenHash(ctx context.Context, tokenHash string) (core.Principal, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT t.id, a.id, a.name, a.created_at, t.last_used_at
		FROM tokens t
		JOIN accounts a ON a.id = t.account_id
		WHERE t.token_hash = ? AND t.revoked_at IS NULL`,
		tokenHash,
	)
	var tokenID, accountID, accountName, created string
	var lastUsed sql.NullString
	if err := row.Scan(&tokenID, &accountID, &accountName, &created, &lastUsed); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return core.Principal{}, auth.ErrUnauthorized
		}
		return core.Principal{}, fmt.Errorf("store: resolve token: %w", err)
	}
	createdAt, err := parseTime(created)
	if err != nil {
		return core.Principal{}, fmt.Errorf("store: resolve token: %w", err)
	}

	// Record usage, throttled — a touch per request would be a write on
	// every authenticated call. A failed touch is logged and does NOT
	// fail authentication: a transient SQLITE_BUSY must not log a valid
	// token out (external review of M1).
	if touchNeeded(lastUsed) {
		if _, err := s.db.ExecContext(ctx,
			`UPDATE tokens SET last_used_at = ? WHERE id = ?`,
			formatTime(time.Now()), tokenID,
		); err != nil {
			s.logger.Warn("token usage touch failed (non-fatal)",
				"token_id", tokenID, "err", err)
		}
	}

	return core.Principal{
		Account: core.Account{ID: accountID, Name: accountName, CreatedAt: createdAt},
		TokenID: tokenID,
	}, nil
}

// PrincipalByTokenHash resolves a non-revoked token to its account. It
// does not write last_used_at — a delivery-time re-check must not turn
// a read into a write, and a SQLITE_BUSY on that write must not be
// confused with revocation.
func (s *Store) PrincipalByTokenHash(ctx context.Context, tokenHash string) (core.Principal, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT t.id, a.id, a.name, a.created_at
		FROM tokens t
		JOIN accounts a ON a.id = t.account_id
		WHERE t.token_hash = ? AND t.revoked_at IS NULL`,
		tokenHash,
	)
	var tokenID, accountID, accountName, created string
	if err := row.Scan(&tokenID, &accountID, &accountName, &created); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return core.Principal{}, auth.ErrUnauthorized
		}
		return core.Principal{}, fmt.Errorf("store: resolve token: %w", err)
	}
	createdAt, err := parseTime(created)
	if err != nil {
		return core.Principal{}, fmt.Errorf("store: resolve token: %w", err)
	}
	return core.Principal{
		Account: core.Account{ID: accountID, Name: accountName, CreatedAt: createdAt},
		TokenID: tokenID,
	}, nil
}

// touchInterval throttles last_used_at updates so hot tokens are not
// written on every authenticated request.
const touchInterval = time.Minute

// touchNeeded reports whether last_used_at is absent or stale enough to
// update. An unparseable value counts as needed (the touch self-heals it).
func touchNeeded(lastUsed sql.NullString) bool {
	if !lastUsed.Valid || lastUsed.String == "" {
		return true
	}
	t, err := parseTime(lastUsed.String)
	if err != nil {
		return true
	}
	return time.Since(t) >= touchInterval
}

// AccountByName resolves an account by its name, oldest first when
// several share it. ErrNotFound when none does.
func (s *Store) AccountByName(ctx context.Context, name string) (core.Account, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, name, created_at FROM accounts
		WHERE name = ? ORDER BY created_at LIMIT 1`, name,
	)
	var acct core.Account
	var created string
	if err := row.Scan(&acct.ID, &acct.Name, &created); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return core.Account{}, ErrNotFound
		}
		return core.Account{}, fmt.Errorf("store: account by name: %w", err)
	}
	at, err := parseTime(created)
	if err != nil {
		return core.Account{}, fmt.Errorf("store: account by name: %w", err)
	}
	acct.CreatedAt = at
	return acct, nil
}

// CountAccounts reports the total number of registered accounts — the
// store side of the global creation ceiling (NOTIMUX_MAX_ACCOUNTS).
func (s *Store) CountAccounts(ctx context.Context) (int64, error) {
	var n int64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM accounts`).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count accounts: %w", err)
	}
	return n, nil
}

// CreateAccountIfBelow inserts a new account only while the total stays
// under max, deciding in the same statement (execConditional holds the
// write lock across the count). Two registrations that pass an earlier
// check together cannot overshoot the ceiling: one inserts, the other
// gets ErrAccountLimit. Callers gate on max > 0 first — under max 0 the
// condition is always false and every insert is refused.
func (s *Store) CreateAccountIfBelow(ctx context.Context, name string, max int64) (core.Account, error) {
	id, err := auth.NewID("acct")
	if err != nil {
		return core.Account{}, err
	}
	now := time.Now().UTC()
	n, err := s.execConditional(ctx,
		`INSERT INTO accounts (id, name, created_at)
		 SELECT ?, ?, ?
		 WHERE (SELECT COUNT(*) FROM accounts) < ?`,
		id, name, formatTime(now), max,
	)
	if err != nil {
		return core.Account{}, err
	}
	if n == 0 {
		return core.Account{}, ErrAccountLimit
	}
	return core.Account{ID: id, Name: name, CreatedAt: now}, nil
}
