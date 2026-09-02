package api

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// The scopes a token can carry.
//
// Two is deliberate. The value of a scope is that someone can reason about it
// before pasting a token into a script, and a long list of fine-grained
// permissions is one nobody reads. "This can look at my data" and "this can
// change my data" is the distinction that actually governs the decision.
const (
	ScopeRead  = "read"
	ScopeWrite = "write"
)

// Scopes is the set a token carries.
type Scopes []string

// ErrScopeDenied is returned when a token lacks the scope a request needs.
// Callers should map it to 403, not 401: the credential is valid, and
// presenting a different one of the same kind will not help.
var ErrScopeDenied = errors.New("api: token scope does not permit this request")

// Has reports whether the set contains a scope.
func (s Scopes) Has(want string) bool {
	for _, got := range s {
		if strings.EqualFold(strings.TrimSpace(got), want) {
			return true
		}
	}
	return false
}

// Valid reports whether every scope is one this package knows.
func (s Scopes) Valid() bool {
	for _, got := range s {
		switch strings.ToLower(strings.TrimSpace(got)) {
		case ScopeRead, ScopeWrite:
		default:
			return false
		}
	}
	return len(s) > 0
}

// Normalise lower-cases and de-duplicates, dropping anything unrecognised.
//
// An empty or entirely unknown set becomes read-only. The safe reading of an
// ambiguous request is the one that cannot change data — a caller that meant
// write can say so explicitly.
func (s Scopes) Normalise() Scopes {
	seen := map[string]bool{}
	out := Scopes{}
	for _, got := range s {
		switch v := strings.ToLower(strings.TrimSpace(got)); v {
		case ScopeRead, ScopeWrite:
			if !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	if len(out) == 0 {
		return Scopes{ScopeRead}
	}
	return out
}

// String renders the set for storage or display.
func (s Scopes) String() string { return strings.Join(s, ",") }

// ParseScopes reads a comma-separated set, for stores without an array type.
func ParseScopes(raw string) Scopes {
	if strings.TrimSpace(raw) == "" {
		return Scopes{ScopeRead}
	}
	return Scopes(strings.Split(raw, ",")).Normalise()
}

// SafeMethod reports whether an HTTP method only reads.
func SafeMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

// AllowsMethod checks a token's scopes against an HTTP method.
//
// Enforcing on the method rather than per handler is what makes a read token
// trustworthy: a route added next year is covered by the same rule, and there
// is no per-endpoint check to forget.
func (s Scopes) AllowsMethod(method string) error {
	if SafeMethod(method) {
		if s.Has(ScopeRead) || s.Has(ScopeWrite) {
			return nil
		}
		return fmt.Errorf("%w: 'read' is required for %s", ErrScopeDenied, method)
	}
	if s.Has(ScopeWrite) {
		return nil
	}
	return fmt.Errorf("%w: 'write' is required for %s", ErrScopeDenied, method)
}
