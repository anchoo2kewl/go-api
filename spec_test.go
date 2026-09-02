package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const minimalSpec = `openapi: 3.1.0
info:
  title: Test API
  version: "1.0"
paths: {}
`

func TestNewSpecRejectsNonsense(t *testing.T) {
	// Embedding the wrong file, or nothing at all because a build tag excluded
	// it, must fail loudly rather than serve a confident 200 of garbage.
	if _, err := NewSpec(nil, SpecYAML); err != ErrEmptySpec {
		t.Errorf("empty document gave %v, want ErrEmptySpec", err)
	}
	if _, err := NewSpec([]byte("hello, world"), SpecYAML); err != ErrNotOpenAPI {
		t.Errorf("plain text gave %v, want ErrNotOpenAPI", err)
	}
	// A YAML document that is valid YAML but not OpenAPI.
	if _, err := NewSpec([]byte("name: something\nvalue: 3\n"), SpecYAML); err != ErrNotOpenAPI {
		t.Errorf("non-OpenAPI YAML gave %v, want ErrNotOpenAPI", err)
	}
	if _, err := NewSpec([]byte(minimalSpec), SpecYAML); err != nil {
		t.Errorf("a valid document was rejected: %v", err)
	}
	if _, err := NewSpec([]byte(`{"openapi":"3.1.0","paths":{}}`), SpecJSON); err != nil {
		t.Errorf("a valid JSON document was rejected: %v", err)
	}
}

func TestSpecHandlerServesTheDocument(t *testing.T) {
	spec := MustSpec([]byte(minimalSpec), SpecYAML)
	rec := httptest.NewRecorder()
	spec.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, SpecPath, nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if body := rec.Body.String(); body != minimalSpec {
		t.Errorf("body = %q", body)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "yaml") {
		t.Errorf("Content-Type = %q", ct)
	}
	if rec.Header().Get("ETag") == "" {
		t.Error("no ETag; every fetch would re-download the document")
	}
	// Tooling fetches this from other origins.
	if rec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Error("the document is not readable cross-origin")
	}
}

func TestSpecHandlerHonoursIfNoneMatch(t *testing.T) {
	spec := MustSpec([]byte(minimalSpec), SpecYAML)

	for _, header := range []string{spec.ETag(), "W/" + spec.ETag(), "*", `"other", ` + spec.ETag()} {
		req := httptest.NewRequest(http.MethodGet, SpecPath, nil)
		req.Header.Set("If-None-Match", header)
		rec := httptest.NewRecorder()
		spec.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusNotModified {
			t.Errorf("If-None-Match %q gave %d, want 304", header, rec.Code)
		}
		if rec.Body.Len() != 0 {
			t.Errorf("If-None-Match %q returned a body with the 304", header)
		}
	}

	// A stale validator must still get the document.
	req := httptest.NewRequest(http.MethodGet, SpecPath, nil)
	req.Header.Set("If-None-Match", `"stale"`)
	rec := httptest.NewRecorder()
	spec.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("a stale ETag gave %d, want 200", rec.Code)
	}
}

func TestSpecHandlerHeadAndMethodGuard(t *testing.T) {
	spec := MustSpec([]byte(minimalSpec), SpecYAML)

	rec := httptest.NewRecorder()
	spec.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodHead, SpecPath, nil))
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Errorf("HEAD gave %d with %d bytes", rec.Code, rec.Body.Len())
	}

	rec = httptest.NewRecorder()
	spec.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, SpecPath, nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST gave %d, want 405", rec.Code)
	}
}

func TestNewDiscovery(t *testing.T) {
	d := NewDiscovery("https://75hard.biswas.me/", "75h_abc123", Scopes{ScopeRead})

	if d.BaseURL != "https://75hard.biswas.me" {
		t.Errorf("BaseURL = %q; the trailing slash should be trimmed", d.BaseURL)
	}
	if d.SpecURL != "https://75hard.biswas.me"+SpecPath {
		t.Errorf("SpecURL = %q", d.SpecURL)
	}
	// The example has to be runnable as printed, or it is decoration.
	if !strings.Contains(d.Example, "75h_abc123") {
		t.Error("the example does not contain the token")
	}
	if !strings.Contains(d.Example, "Authorization: Bearer") {
		t.Error("the example does not show how to present the token")
	}
}

func TestNewSpecAcceptsSwagger2(t *testing.T) {
	// swaggo emits Swagger 2.0 and puts the version key last, after every
	// definition. A head-only scan missed it, which rejected exactly the
	// documents this needs to accept.
	body := "info:\n  title: Generated\npaths: {}\n" +
		strings.Repeat("definitions:\n  Thing:\n    type: object\n", 300) +
		"swagger: \"2.0\"\n"

	if len(body) <= 4096 {
		t.Fatalf("fixture is only %d bytes; it must exceed the old scan window", len(body))
	}
	if _, err := NewSpec([]byte(body), SpecYAML); err != nil {
		t.Errorf("a Swagger 2.0 document was rejected: %v", err)
	}
	if _, err := NewSpec([]byte(`{"swagger":"2.0","paths":{}}`), SpecJSON); err != nil {
		t.Errorf("a Swagger 2.0 JSON document was rejected: %v", err)
	}
	// Still not an API description.
	if _, err := NewSpec([]byte("name: something\n"), SpecYAML); err != ErrNotOpenAPI {
		t.Errorf("non-spec YAML gave %v, want ErrNotOpenAPI", err)
	}
}
