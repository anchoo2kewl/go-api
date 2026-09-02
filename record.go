package api

import (
	"errors"
	"fmt"
	"time"
)

// Reasons a token is refused. All four are authentication failures rather than
// scope failures, and callers should map them to 401 — except ErrScopeDenied,
// which is a 403.
var (
	// ErrNotFound is returned by a Store when no token matches the hash. It is
	// deliberately indistinguishable from a wrong token to the caller.
	ErrNotFound = errors.New("api: no such token")
	// ErrRevoked means the token was withdrawn.
	ErrRevoked = errors.New("api: token has been revoked")
	// ErrExpired means the token is past its expiry.
	ErrExpired = errors.New("api: token has expired")
	// ErrSubjectUnavailable means the account behind the token is gone.
	ErrSubjectUnavailable = errors.New("api: the account for this token is unavailable")
)

// Record is a stored token's metadata, without the secret.
//
// It carries no identifier and no owner: those are the application's, and
// differ across the apps this serves (UUID here, integer there). A Store
// returns this alongside whatever subject the application uses.
type Record struct {
	// Name is what the token is for, so an unfamiliar one can be judged
	// before it is revoked.
	Name string
	// Prefix is the identifying, non-secret leading portion.
	Prefix string
	// Scopes governs what the token may do.
	Scopes Scopes
	// Active is false once the token has been revoked.
	Active bool
	// ExpiresAt is nil for a token that never expires.
	ExpiresAt *time.Time
	// LastUsedAt is the previous use, for spotting a token nobody needs.
	LastUsedAt *time.Time
	CreatedAt  time.Time
}

// Expired reports whether the record is past its expiry, as at now.
func (r Record) Expired(now time.Time) bool {
	return r.ExpiresAt != nil && now.After(*r.ExpiresAt)
}

// Verify checks a record against a request method.
//
// The order matters: revocation and expiry are checked before scope, so a
// withdrawn token reports that it is withdrawn rather than that it lacks a
// permission it would never be allowed to use anyway.
func (r Record) Verify(method string, now time.Time) error {
	if !r.Active {
		return ErrRevoked
	}
	if r.Expired(now) {
		return fmt.Errorf("%w at %s", ErrExpired, r.ExpiresAt.UTC().Format(time.RFC3339))
	}
	return r.Scopes.AllowsMethod(method)
}
