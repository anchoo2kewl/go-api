package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// memStore is an in-memory Store keyed by hash, standing in for a database.
type memStore struct {
	records  map[string]Record
	owners   map[string]int64
	touched  int
	touchErr error
}

func (m *memStore) Lookup(_ context.Context, hash string) (Record, int64, error) {
	r, ok := m.records[hash]
	if !ok {
		return Record{}, 0, ErrNotFound
	}
	return r, m.owners[hash], nil
}

func (m *memStore) Touch(_ context.Context, _ string) error {
	m.touched++
	return m.touchErr
}

func newFixture(t *testing.T, scopes Scopes, mutate func(*Record)) (
	*Authenticator[int64], *memStore, string,
) {
	t.Helper()
	scheme := NewScheme("75h_")
	cred, err := scheme.Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	rec := Record{Name: "test", Prefix: cred.Prefix, Scopes: scopes, Active: true}
	if mutate != nil {
		mutate(&rec)
	}
	store := &memStore{
		records: map[string]Record{cred.Hash: rec},
		owners:  map[string]int64{cred.Hash: 42},
	}
	return NewAuthenticator[int64](scheme, store), store, cred.Plaintext
}

func TestAuthenticateSuccess(t *testing.T) {
	auth, store, token := newFixture(t, Scopes{ScopeRead}, nil)

	subject, record, err := auth.Authenticate(context.Background(), token, http.MethodGet)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if subject != 42 {
		t.Errorf("subject = %d, want 42", subject)
	}
	if record.Name != "test" {
		t.Errorf("record = %+v", record)
	}
	if store.touched != 1 {
		t.Errorf("touched %d times, want 1", store.touched)
	}
}

func TestReadTokenCannotWrite(t *testing.T) {
	// The property the whole scope model exists for.
	auth, _, token := newFixture(t, Scopes{ScopeRead}, nil)

	for _, method := range []string{
		http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete,
	} {
		subject, _, err := auth.Authenticate(context.Background(), token, method)
		if !errors.Is(err, ErrScopeDenied) {
			t.Errorf("%s gave %v, want ErrScopeDenied", method, err)
		}
		// A caller that ignores the error must not end up acting as someone.
		if subject != 0 {
			t.Errorf("%s returned subject %d on failure", method, subject)
		}
		if StatusFor(err) != http.StatusForbidden {
			t.Errorf("%s maps to %d, want 403", method, StatusFor(err))
		}
	}

	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions} {
		if _, _, err := auth.Authenticate(context.Background(), token, method); err != nil {
			t.Errorf("%s was refused for a read token: %v", method, err)
		}
	}
}

func TestWriteTokenCanRead(t *testing.T) {
	// Write implies read; requiring both listed would be a trap.
	auth, _, token := newFixture(t, Scopes{ScopeWrite}, nil)

	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
		if _, _, err := auth.Authenticate(context.Background(), token, method); err != nil {
			t.Errorf("%s was refused for a write token: %v", method, err)
		}
	}
}

func TestRevokedAndExpired(t *testing.T) {
	past := time.Now().Add(-time.Hour)

	revoked, _, token := newFixture(t, Scopes{ScopeWrite}, func(r *Record) { r.Active = false })
	if _, _, err := revoked.Authenticate(context.Background(), token, http.MethodGet); !errors.Is(err, ErrRevoked) {
		t.Errorf("revoked token gave %v, want ErrRevoked", err)
	}

	expired, _, token2 := newFixture(t, Scopes{ScopeWrite}, func(r *Record) { r.ExpiresAt = &past })
	if _, _, err := expired.Authenticate(context.Background(), token2, http.MethodGet); !errors.Is(err, ErrExpired) {
		t.Errorf("expired token gave %v, want ErrExpired", err)
	}

	// Revocation is reported ahead of scope: a withdrawn token should say so,
	// not complain about a permission it will never be allowed to use.
	both, _, token3 := newFixture(t, Scopes{ScopeRead}, func(r *Record) { r.Active = false })
	if _, _, err := both.Authenticate(context.Background(), token3, http.MethodPost); !errors.Is(err, ErrRevoked) {
		t.Errorf("got %v, want ErrRevoked ahead of the scope failure", err)
	}
}

func TestUnknownAndForeignTokens(t *testing.T) {
	auth, store, _ := newFixture(t, Scopes{ScopeRead}, nil)

	unknown, _ := NewScheme("75h_").Generate()
	if _, _, err := auth.Authenticate(context.Background(), unknown.Plaintext, http.MethodGet); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown token gave %v, want ErrNotFound", err)
	}

	// A JWT must be rejected without reaching the store at all.
	before := store.touched
	if _, _, err := auth.Authenticate(context.Background(), "eyJhbGciOiJI.abc.def", http.MethodGet); !errors.Is(err, ErrNotFound) {
		t.Errorf("a JWT gave %v, want ErrNotFound", err)
	}
	if store.touched != before {
		t.Error("a malformed credential reached the store")
	}
}

func TestTouchFailureDoesNotFailTheRequest(t *testing.T) {
	auth, store, token := newFixture(t, Scopes{ScopeRead}, nil)
	store.touchErr = errors.New("database is having a moment")

	var reported error
	auth.OnTouchError = func(err error) { reported = err }

	if _, _, err := auth.Authenticate(context.Background(), token, http.MethodGet); err != nil {
		t.Errorf("bookkeeping failure broke authentication: %v", err)
	}
	if reported == nil {
		t.Error("the touch error was swallowed without being reported")
	}
}

func TestAuthenticateRequest(t *testing.T) {
	auth, _, token := newFixture(t, Scopes{ScopeRead}, nil)

	req := httptest.NewRequest(http.MethodGet, "/api/summary", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	if _, _, err := auth.AuthenticateRequest(req); err != nil {
		t.Fatalf("AuthenticateRequest: %v", err)
	}

	// A missing or malformed header falls through as ErrNotFound, so the app
	// can try its other authentication path.
	for _, header := range []string{"", "Basic abc", "Bearer", token} {
		req := httptest.NewRequest(http.MethodGet, "/api/summary", nil)
		if header != "" {
			req.Header.Set("Authorization", header)
		}
		if _, _, err := auth.AuthenticateRequest(req); !errors.Is(err, ErrNotFound) {
			t.Errorf("header %q gave %v, want ErrNotFound", header, err)
		}
	}
}

func TestPublicMessageDoesNotLeak(t *testing.T) {
	// "No such token" and "revoked" must look identical from outside, or a
	// prober learns which strings were once real.
	if PublicMessage(ErrNotFound) != PublicMessage(ErrRevoked) {
		t.Error("not-found and revoked produce different messages")
	}
	if PublicMessage(ErrExpired) != PublicMessage(ErrNotFound) {
		t.Error("expired is distinguishable from not-found")
	}
	// A scope failure is specific: the caller holds a valid credential and
	// needs to know what it lacks.
	msg := PublicMessage(ErrScopeDenied)
	if msg == PublicMessage(ErrNotFound) || msg == "" {
		t.Errorf("scope message = %q, want something specific", msg)
	}
}

func TestScopesNormalise(t *testing.T) {
	cases := []struct {
		in   Scopes
		want string
	}{
		{Scopes{"READ"}, "read"},
		{Scopes{"read", "read"}, "read"},
		{Scopes{"read", "write"}, "read,write"},
		{Scopes{" write "}, "write"},
		// Unknown or empty collapses to read: the safe reading of an
		// ambiguous request is the one that cannot change data.
		{Scopes{"admin"}, "read"},
		{Scopes{}, "read"},
		{nil, "read"},
	}
	for _, tc := range cases {
		if got := tc.in.Normalise().String(); got != tc.want {
			t.Errorf("%v normalised to %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParseScopes(t *testing.T) {
	if got := ParseScopes("read,write").String(); got != "read,write" {
		t.Errorf("got %q", got)
	}
	if got := ParseScopes("").String(); got != "read" {
		t.Errorf("empty parsed to %q, want read", got)
	}
	if got := ParseScopes("nonsense").String(); got != "read" {
		t.Errorf("unknown parsed to %q, want read", got)
	}
}
