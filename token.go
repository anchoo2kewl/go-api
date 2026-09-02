// Package api implements personal API tokens: issuing them, storing them
// safely, and authenticating requests that carry one.
//
// The scheme is one every app here shares, with a per-application prefix:
//
//	<prefix>_<64 hex characters>
//
// The prefix makes a token recognisable on sight — in a log, a config file, a
// support ticket — as belonging to a particular application rather than being
// an anonymous blob. Everything after it is 32 bytes from crypto/rand.
//
// Only the SHA-256 of the whole string is ever stored. The plaintext is shown
// once, at creation, and cannot be recovered: a leaked database yields hashes,
// not working credentials.
//
// The package owns the cryptography and the scope rules. It deliberately owns
// no storage and no web framework — apps here run Postgres and SQLite, Echo
// and chi, UUID and integer keys, and a library that picked one of each would
// be usable by exactly one of them.
package api

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// DefaultEntropyBytes is the randomness behind a token. 32 bytes is well past
// anything brute-forceable and keeps the string a manageable 64 hex chars.
const DefaultEntropyBytes = 32

// PrefixDisplayChars is how much of the random part is kept in clear alongside
// the hash, so a token can be identified in a list and revoked without the
// secret ever being stored. Eight hex characters name a token; they are far
// too few to reconstruct one.
const PrefixDisplayChars = 8

// Scheme is one application's token format.
//
// Prefix is the only part that differs between applications — "fw_" for
// folioworth, "75h_" for 75hard — so a token found anywhere says which system
// issued it.
type Scheme struct {
	// Prefix marks the application. A trailing underscore is added if absent,
	// so both "fw" and "fw_" behave the same.
	Prefix string
	// EntropyBytes overrides DefaultEntropyBytes. Values below it are refused
	// rather than quietly weakening every token the app issues.
	EntropyBytes int
}

// NewScheme builds a scheme for an application prefix.
func NewScheme(prefix string) Scheme { return Scheme{Prefix: prefix} }

// ErrWeakEntropy is returned when a scheme asks for less randomness than the
// default. Tokens are bearer credentials with no second factor behind them.
var ErrWeakEntropy = errors.New("api: token entropy below the safe minimum")

// marker returns the prefix with its trailing underscore.
func (s Scheme) marker() string {
	p := strings.TrimSpace(s.Prefix)
	if p == "" {
		return "_"
	}
	if !strings.HasSuffix(p, "_") {
		p += "_"
	}
	return p
}

func (s Scheme) entropy() int {
	if s.EntropyBytes == 0 {
		return DefaultEntropyBytes
	}
	return s.EntropyBytes
}

// Credential is a freshly issued token, split into the part shown to the
// person and the parts the database keeps.
type Credential struct {
	// Plaintext is the secret. It is returned exactly once, on creation, and
	// is not recoverable afterwards.
	Plaintext string
	// Hash is what to store: the SHA-256 of Plaintext, hex encoded.
	Hash string
	// Prefix is the leading, non-secret portion, safe to store and display.
	Prefix string
}

// Generate issues a new token.
func (s Scheme) Generate() (Credential, error) {
	n := s.entropy()
	if n < DefaultEntropyBytes {
		return Credential{}, fmt.Errorf("%w: %d bytes, minimum is %d",
			ErrWeakEntropy, n, DefaultEntropyBytes)
	}

	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		// A failing CSPRNG must stop the issue outright. Falling back to a
		// weaker source would produce a token that looks identical and
		// protects nothing.
		return Credential{}, fmt.Errorf("api: reading randomness: %w", err)
	}

	plaintext := s.marker() + hex.EncodeToString(buf)
	return Credential{
		Plaintext: plaintext,
		Hash:      s.Hash(plaintext),
		Prefix:    s.PrefixOf(plaintext),
	}, nil
}

// Hash returns the value to store for a token.
//
// Plain SHA-256 is correct here and would be wrong for a password. The input
// is 32 bytes of CSPRNG output, so there is no dictionary to attack and no
// low-entropy guess for a work factor to slow down — while every authenticated
// request has to verify one, which rules out bcrypt on latency alone.
func (s Scheme) Hash(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}

// PrefixOf returns the identifying, non-secret leading portion of a token:
// the application marker plus PrefixDisplayChars of the random part.
func (s Scheme) PrefixOf(plaintext string) string {
	n := len(s.marker()) + PrefixDisplayChars
	if len(plaintext) < n {
		return plaintext
	}
	return plaintext[:n]
}

// Issued reports whether a string looks like a token from this scheme.
//
// Used to tell an API token from a session JWT arriving in the same
// Authorization header, so the right verification path runs. It is a routing
// decision, never an authentication one.
func (s Scheme) Issued(token string) bool {
	if !strings.HasPrefix(token, s.marker()) {
		return false
	}
	body := token[len(s.marker()):]
	if len(body) != s.entropy()*2 {
		return false
	}
	// Reject anything that is not hex before it reaches a database lookup.
	_, err := hex.DecodeString(body)
	return err == nil
}

// EqualHash compares two hashes in constant time.
//
// Callers that look a token up by hash get constant-time behaviour from the
// index and do not need this; it exists for the case where a candidate hash is
// compared against one already in hand, where a byte-wise comparison would
// leak how much of it matched.
func EqualHash(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
