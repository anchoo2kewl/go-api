package api

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestGenerateShape(t *testing.T) {
	// Each application supplies its own prefix; the structure around it is
	// what this package fixes.
	for _, prefix := range []string{"fw_", "75h_", "tk"} {
		s := NewScheme(prefix)

		cred, err := s.Generate()
		if err != nil {
			t.Fatalf("%s: Generate: %v", prefix, err)
		}

		marker := s.marker()
		if !strings.HasPrefix(cred.Plaintext, marker) {
			t.Errorf("%s: token %q does not start with the marker", prefix, cred.Plaintext)
		}
		body := strings.TrimPrefix(cred.Plaintext, marker)
		if len(body) != DefaultEntropyBytes*2 {
			t.Errorf("%s: body is %d chars, want %d", prefix, len(body), DefaultEntropyBytes*2)
		}
		if _, err := hex.DecodeString(body); err != nil {
			t.Errorf("%s: body is not hex: %v", prefix, err)
		}
		if cred.Prefix != marker+body[:PrefixDisplayChars] {
			t.Errorf("%s: prefix = %q", prefix, cred.Prefix)
		}
		// The stored prefix must not be the secret.
		if cred.Prefix == cred.Plaintext {
			t.Errorf("%s: the stored prefix is the whole token", prefix)
		}
		if !s.Issued(cred.Plaintext) {
			t.Errorf("%s: scheme does not recognise its own token", prefix)
		}
	}
}

func TestPrefixLengthFollowsTheApplicationPrefix(t *testing.T) {
	// folioworth's "fw_" and 75hard's "75h_" are different lengths, so the
	// stored prefix cannot be a hardcoded 11 characters.
	fw := NewScheme("fw_")
	h75 := NewScheme("75h_")

	a, _ := fw.Generate()
	b, _ := h75.Generate()

	if len(a.Prefix) != 3+PrefixDisplayChars {
		t.Errorf("fw prefix = %q (%d chars)", a.Prefix, len(a.Prefix))
	}
	if len(b.Prefix) != 4+PrefixDisplayChars {
		t.Errorf("75h prefix = %q (%d chars)", b.Prefix, len(b.Prefix))
	}
}

func TestGenerateIsUnique(t *testing.T) {
	s := NewScheme("fw_")
	seen := map[string]bool{}
	for i := 0; i < 500; i++ {
		cred, err := s.Generate()
		if err != nil {
			t.Fatalf("Generate: %v", err)
		}
		if seen[cred.Plaintext] {
			t.Fatal("generated a duplicate token")
		}
		seen[cred.Plaintext] = true
	}
}

func TestHashIsStableAndOneWay(t *testing.T) {
	s := NewScheme("fw_")
	cred, _ := s.Generate()

	if s.Hash(cred.Plaintext) != cred.Hash {
		t.Error("hashing is not deterministic; every lookup would miss")
	}
	if len(cred.Hash) != 64 {
		t.Errorf("hash is %d chars, want 64", len(cred.Hash))
	}
	// The stored value must not contain the secret in any form.
	if strings.Contains(cred.Hash, strings.TrimPrefix(cred.Plaintext, s.marker())) {
		t.Error("the hash contains the token body")
	}
	other, _ := s.Generate()
	if cred.Hash == other.Hash {
		t.Error("two tokens hashed identically")
	}
}

func TestIssuedRejectsForeignCredentials(t *testing.T) {
	s := NewScheme("75h_")
	cred, _ := s.Generate()

	// Routing decision: a JWT arriving in the same header must not be sent
	// down the token path.
	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.abc"
	if s.Issued(jwt) {
		t.Error("a JWT was mistaken for an API token")
	}
	// Another application's token is not ours.
	fw, _ := NewScheme("fw_").Generate()
	if s.Issued(fw.Plaintext) {
		t.Error("another application's token was accepted as ours")
	}
	// Right prefix, wrong shape.
	if s.Issued("75h_short") {
		t.Error("a truncated token passed the shape check")
	}
	if s.Issued(cred.Plaintext[:len(cred.Plaintext)-1] + "zz") {
		t.Error("a non-hex body passed the shape check")
	}
	if s.Issued("") {
		t.Error("an empty string passed the shape check")
	}
	if !s.Issued(cred.Plaintext) {
		t.Error("a genuine token was rejected")
	}
}

func TestWeakEntropyRefused(t *testing.T) {
	// Silently issuing a weaker token would be invisible: it looks the same
	// and protects far less.
	s := Scheme{Prefix: "fw_", EntropyBytes: 8}
	if _, err := s.Generate(); err == nil {
		t.Fatal("an 8-byte token was issued")
	}
}

func TestEqualHash(t *testing.T) {
	if !EqualHash("abc", "abc") {
		t.Error("identical hashes compared unequal")
	}
	if EqualHash("abc", "abd") || EqualHash("abc", "abcd") {
		t.Error("differing hashes compared equal")
	}
}
