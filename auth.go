package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
)

// Store is how an application looks a token up.
//
// Lookup receives the SHA-256 hash, never the token itself, so an
// implementation cannot accidentally log or persist the secret. It returns the
// stored metadata and whatever subject the application identifies users by:
// an integer id, a UUID, a whole user struct — hence the type parameter.
//
// A hash that matches nothing must return ErrNotFound.
type Store[S any] interface {
	Lookup(ctx context.Context, hash string) (Record, S, error)
}

// Toucher is an optional Store extension for recording use.
//
// Separate from Store because it is a write on the read path: an application
// may want to sample it, defer it, or skip it entirely, and failing to record
// a timestamp must never fail the request that triggered it.
type Toucher interface {
	Touch(ctx context.Context, hash string) error
}

// Authenticator verifies bearer tokens against a Store.
type Authenticator[S any] struct {
	Scheme Scheme
	Store  Store[S]
	// Now overrides the clock, for tests. Nil means time.Now.
	Now func() time.Time
	// OnTouchError, when set, is called if recording use fails. The request
	// proceeds regardless. Nil discards the error.
	OnTouchError func(error)
}

// NewAuthenticator builds an authenticator for a scheme and store.
func NewAuthenticator[S any](scheme Scheme, store Store[S]) *Authenticator[S] {
	return &Authenticator[S]{Scheme: scheme, Store: store}
}

func (a *Authenticator[S]) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// Authenticate verifies a plaintext token for a request method.
//
// It returns the subject and the record on success. Every failure path returns
// a zero subject, so a caller that ignores the error cannot accidentally act
// as someone.
func (a *Authenticator[S]) Authenticate(
	ctx context.Context, plaintext, method string,
) (S, Record, error) {
	var zero S

	if !a.Scheme.Issued(plaintext) {
		return zero, Record{}, ErrNotFound
	}

	record, subject, err := a.Store.Lookup(ctx, a.Scheme.Hash(plaintext))
	if err != nil {
		return zero, Record{}, err
	}
	if err := record.Verify(method, a.now()); err != nil {
		return zero, record, err
	}

	// Best effort, after the decision is made: a token that authenticated is
	// used whether or not the bookkeeping succeeds.
	if toucher, ok := a.Store.(Toucher); ok {
		if err := toucher.Touch(ctx, a.Scheme.Hash(plaintext)); err != nil && a.OnTouchError != nil {
			a.OnTouchError(err)
		}
	}
	return subject, record, nil
}

// AuthenticateRequest reads the Authorization header and verifies it.
//
// It returns ErrNotFound when the header is missing, malformed, or carries a
// credential this scheme did not issue — a session JWT, say — so a caller can
// fall through to its other authentication path.
func (a *Authenticator[S]) AuthenticateRequest(r *http.Request) (S, Record, error) {
	var zero S

	token, ok := BearerToken(r)
	if !ok {
		return zero, Record{}, ErrNotFound
	}
	return a.Authenticate(r.Context(), token, r.Method)
}

// BearerToken extracts a bearer credential from a request.
func BearerToken(r *http.Request) (string, bool) {
	header := r.Header.Get("Authorization")
	if header == "" {
		return "", false
	}
	scheme, credential, found := strings.Cut(header, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	credential = strings.TrimSpace(credential)
	return credential, credential != ""
}

// StatusFor maps an authentication error to an HTTP status.
//
// A scope failure is 403 and everything else 401: the distinction is whether
// presenting a different credential of the same kind could help. It could not
// for a token that is merely read-only, and telling the caller to authenticate
// again would send them round a loop.
func StatusFor(err error) int {
	switch {
	case err == nil:
		return http.StatusOK
	case errors.Is(err, ErrScopeDenied):
		return http.StatusForbidden
	default:
		return http.StatusUnauthorized
	}
}

// PublicMessage renders an error safe to return to the caller.
//
// Every authentication failure collapses to one message. Distinguishing "no
// such token" from "revoked" would confirm to whoever is probing that a
// particular string was once real; scope failures are specific because the
// caller holds a valid credential and needs to know what it lacks.
func PublicMessage(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrScopeDenied):
		return err.Error()
	default:
		return "invalid or expired API token"
	}
}
