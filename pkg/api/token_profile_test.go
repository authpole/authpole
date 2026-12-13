package api_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/authpole/authpole/pkg/api"
	"github.com/authpole/authpole/pkg/cache"
	"github.com/authpole/authpole/pkg/models"
	"github.com/authpole/authpole/pkg/storage"
)

type adminClient struct {
	t  *testing.T
	ts *httptest.Server
}

func newAdminClient(t *testing.T) *adminClient {
	t.Helper()
	store, err := storage.NewMemoryStorage()
	if err != nil {
		t.Fatalf("memory storage: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ts := httptest.NewServer(api.NewServer(store, cache.NewMemoryCache()))
	t.Cleanup(ts.Close)
	return &adminClient{t: t, ts: ts}
}

func (c *adminClient) do(method, path, body string, headers map[string]string) (int, []byte) {
	c.t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, c.ts.URL+path, reader)
	req.Header.Set("X-Admin-Token", "authpole_admin_secret_token_123")
	req.Header.Set("X-Organization-ID", "acme")
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

func TestTokenProfileCRUDAndAppAttachment(t *testing.T) {
	c := newAdminClient(t)

	// Builtin defaults are exposed read-only.
	status, body := c.do(http.MethodGet, "/api/v1/token-profiles/_builtin", "", nil)
	if status != http.StatusOK {
		t.Fatalf("GET _builtin = %d: %s", status, body)
	}
	var builtin models.TokenProfile
	_ = json.Unmarshal(body, &builtin)
	if builtin.AccessTokenTTLSeconds != 900 || !builtin.RefreshTokenEnabled {
		t.Fatalf("unexpected builtin profile: %+v", builtin)
	}

	// Out-of-bounds values are rejected.
	status, body = c.do(http.MethodPost, "/api/v1/token-profiles", `{"id":"bad","access_token_ttl_seconds":604800}`, nil)
	if status != http.StatusBadRequest {
		t.Fatalf("expected 400 for a week-long access token, got %d: %s", status, body)
	}

	// Create. Unset ID-token TTL falls back to the default.
	status, body = c.do(http.MethodPost, "/api/v1/token-profiles",
		`{"id":"mobile","name":"Mobile","access_token_ttl_seconds":3600,"refresh_token_enabled":true,"refresh_token_ttl_seconds":2592000,"refresh_token_max_lifetime_seconds":7776000}`, nil)
	if status != http.StatusOK {
		t.Fatalf("create profile = %d: %s", status, body)
	}
	var created models.TokenProfile
	_ = json.Unmarshal(body, &created)
	if created.Version == "" || created.IDTokenTTLSeconds != 900 || created.OrganizationID != "acme" {
		t.Fatalf("unexpected created profile: %+v", created)
	}

	// A second create with the same ID must not overwrite it.
	status, body = c.do(http.MethodPost, "/api/v1/token-profiles", `{"id":"mobile","access_token_ttl_seconds":60}`, nil)
	if status != http.StatusBadRequest || !strings.Contains(string(body), "already exists") {
		t.Fatalf("expected duplicate create to be refused, got %d: %s", status, body)
	}

	// Attaching an unknown profile to an app is refused.
	status, body = c.do(http.MethodPost, "/api/v1/apps", `{"id":"web","token_profile_id":"nope"}`, nil)
	if status != http.StatusBadRequest {
		t.Fatalf("expected 400 attaching a missing profile, got %d: %s", status, body)
	}
	status, body = c.do(http.MethodPost, "/api/v1/apps", `{"id":"web","token_profile_id":"_builtin"}`, nil)
	if status != http.StatusBadRequest {
		t.Fatalf("expected 400 attaching the builtin pseudo-profile, got %d: %s", status, body)
	}

	// Attaching an existing one works.
	status, body = c.do(http.MethodPost, "/api/v1/apps", `{"id":"web","token_profile_id":"mobile"}`, nil)
	if status != http.StatusOK {
		t.Fatalf("attach profile = %d: %s", status, body)
	}

	// An in-use profile cannot be deleted.
	status, body = c.do(http.MethodDelete, "/api/v1/token-profiles/mobile", "", nil)
	if status != http.StatusUnprocessableEntity || !strings.Contains(string(body), "web") {
		t.Fatalf("expected 422 deleting an in-use profile, got %d: %s", status, body)
	}

	// Detach, then delete.
	status, body = c.do(http.MethodGet, "/api/v1/apps/web", "", nil)
	if status != http.StatusOK {
		t.Fatalf("get app = %d: %s", status, body)
	}
	var app models.Application
	_ = json.Unmarshal(body, &app)
	app.TokenProfileID = ""
	payload, _ := json.Marshal(app)
	if status, body = c.do(http.MethodPost, "/api/v1/apps", string(payload), nil); status != http.StatusOK {
		t.Fatalf("detach profile = %d: %s", status, body)
	}
	if status, body = c.do(http.MethodDelete, "/api/v1/token-profiles/mobile", "", nil); status != http.StatusOK {
		t.Fatalf("delete profile = %d: %s", status, body)
	}
	if status, _ = c.do(http.MethodGet, "/api/v1/token-profiles/mobile", "", nil); status != http.StatusNotFound {
		t.Fatalf("expected deleted profile to be gone, got %d", status)
	}
}
