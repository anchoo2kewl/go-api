package api

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// A token is only half of what someone needs to use an API. The other half is
// a description of what the API offers, and the value of a machine-readable
// one is that a person can hand both to a tool — an LLM, a client generator, a
// test harness — and have it work out the calls without being told.
//
// So an application ships its OpenAPI document alongside its tokens, and this
// serves it under one convention everywhere.

// SpecFormat is how a document is encoded.
type SpecFormat string

const (
	// SpecYAML is the usual choice: readable, and what most tooling expects.
	SpecYAML SpecFormat = "yaml"
	SpecJSON SpecFormat = "json"
)

// SpecPath is where a document is served by convention across these apps, so
// anything pointed at one API can find the others without being reconfigured.
const SpecPath = "/api/openapi.yaml"

// Spec is an application's OpenAPI document, ready to serve.
type Spec struct {
	body   []byte
	format SpecFormat
	etag   string
	// modTime lets conditional requests work on time as well as on the tag.
	modTime time.Time
}

// ErrEmptySpec is returned when a document has no content.
var ErrEmptySpec = errors.New("api: the OpenAPI document is empty")

// ErrNotOpenAPI is returned when a document carries neither an OpenAPI nor a
// Swagger version field, and so is not an API description at all.
var ErrNotOpenAPI = errors.New("api: the document has no 'openapi' or 'swagger' version field")

// NewSpec wraps an OpenAPI document.
//
// The content is checked to be a plausible OpenAPI document, not merely
// non-empty: an application that embeds the wrong file, or embeds nothing
// because a build tag excluded it, should fail at startup rather than serve a
// confident 200 containing garbage to whatever is relying on it.
func NewSpec(body []byte, format SpecFormat) (*Spec, error) {
	if len(body) == 0 {
		return nil, ErrEmptySpec
	}
	if !looksLikeOpenAPI(body, format) {
		return nil, ErrNotOpenAPI
	}

	sum := sha256.Sum256(body)
	return &Spec{
		body:   body,
		format: format,
		// Strong ETag: the document is a fixed byte sequence, so its hash is
		// exactly the validator HTTP wants.
		etag:    `"` + hex.EncodeToString(sum[:16]) + `"`,
		modTime: time.Now().UTC().Truncate(time.Second),
	}, nil
}

// MustSpec is NewSpec for an embedded document, panicking on a bad one.
//
// Intended for package-level initialisation of a file embedded at build time,
// where a failure is a build mistake rather than a runtime condition.
func MustSpec(body []byte, format SpecFormat) *Spec {
	spec, err := NewSpec(body, format)
	if err != nil {
		panic(fmt.Sprintf("api: invalid OpenAPI document: %v", err))
	}
	return spec
}

// looksLikeOpenAPI checks for the version field an API description carries.
//
// Both spellings are accepted. OpenAPI 3 uses "openapi", Swagger 2.0 uses
// "swagger", and a generator like swaggo still emits the latter — refusing it
// would force a conversion that serves no one, when the document describes the
// API perfectly well either way.
func looksLikeOpenAPI(body []byte, format SpecFormat) bool {
	// The whole document is scanned rather than a prefix: swaggo puts the
	// version key last, after every definition, so a head-only check misses it
	// on exactly the documents this exists to accept.
	text := string(body)
	if format == SpecJSON {
		return strings.Contains(text, `"openapi"`) || strings.Contains(text, `"swagger"`)
	}
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "openapi:") || strings.HasPrefix(trimmed, "swagger:") {
			return true
		}
	}
	return false
}

// ContentType returns the media type for the document.
func (s *Spec) ContentType() string {
	if s.format == SpecJSON {
		return "application/json; charset=utf-8"
	}
	// application/yaml is the registered type (RFC 9512); text/yaml remains
	// common, but tooling handles the registered one and it renders inline.
	return "application/yaml; charset=utf-8"
}

// Bytes returns the raw document.
func (s *Spec) Bytes() []byte { return s.body }

// ETag returns the document's validator.
func (s *Spec) ETag() string { return s.etag }

// Handler serves the document.
//
// It is deliberately unauthenticated by default. The document describes the
// shape of the API, not anyone's data, and requiring a credential to discover
// how to present a credential is a loop — the same reason OpenAPI documents
// are conventionally public. An application that disagrees can wrap this.
func (s *Spec) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		w.Header().Set("Content-Type", s.ContentType())
		w.Header().Set("ETag", s.etag)
		// Short and revalidated: the document changes only on deploy, but a
		// stale one sends a client at endpoints that no longer exist.
		w.Header().Set("Cache-Control", "public, max-age=300, must-revalidate")

		// The document is public and consumed by tooling from other origins.
		w.Header().Set("Access-Control-Allow-Origin", "*")

		if match := r.Header.Get("If-None-Match"); match != "" && etagMatches(match, s.etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = w.Write(s.body)
	})
}

// etagMatches handles a comma-separated If-None-Match, and the weak prefix.
func etagMatches(header, etag string) bool {
	for _, candidate := range strings.Split(header, ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == "*" || candidate == etag {
			return true
		}
		if strings.TrimPrefix(candidate, "W/") == etag {
			return true
		}
	}
	return false
}

// Discovery is what a caller needs to start using the API, returned alongside
// a newly created token.
//
// This exists because the moment a token is issued is the one moment its
// plaintext is available, and therefore the only moment a complete, working
// example can be produced. Handing over a token and leaving someone to find
// the documentation separately is where most of the friction lives.
type Discovery struct {
	// BaseURL the API is served from.
	BaseURL string `json:"base_url"`
	// SpecURL is the OpenAPI document.
	SpecURL string `json:"spec_url"`
	// AuthScheme describes how to present the token.
	AuthScheme string `json:"auth_scheme"`
	// Example is a ready-to-run request, token included.
	Example string `json:"example"`
	// Scopes the issued token carries.
	Scopes Scopes `json:"scopes"`
}

// NewDiscovery builds the guidance to return with a freshly issued token.
//
// The token is embedded in the example on purpose: it is being returned in
// this response regardless, and a copyable command that works on the first try
// is the difference between a feature used and one abandoned.
func NewDiscovery(baseURL, plaintext string, scopes Scopes) Discovery {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	return Discovery{
		BaseURL:    base,
		SpecURL:    base + SpecPath,
		AuthScheme: "Bearer",
		Example: fmt.Sprintf(
			"curl -H 'Authorization: Bearer %s' %s/api/summary", plaintext, base),
		Scopes: scopes,
	}
}
