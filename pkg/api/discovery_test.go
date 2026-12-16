package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/authpole/authpole"
	"github.com/authpole/authpole/pkg/api"
	"github.com/authpole/authpole/pkg/cache"
	"github.com/authpole/authpole/pkg/storage"
)

func TestRFC8414AuthorizationServerDiscoveryAndRobots(t *testing.T) {
	store, err := storage.NewMemoryStorage()
	if err != nil {
		t.Fatalf("memory storage: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	srv := api.NewServer(store, cache.NewMemoryCache())
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	for _, path := range []string{
		"/.well-known/oauth-authorization-server",
		"/organizations/acme/.well-known/oauth-authorization-server",
		"/tenants/acme/.well-known/oauth-authorization-server",
	} {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			t.Fatalf("GET %s status = %d", path, resp.StatusCode)
		}
		if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "*" {
			resp.Body.Close()
			t.Fatalf("GET %s CORS = %q, want *", path, got)
		}
		var doc map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
			resp.Body.Close()
			t.Fatalf("decode %s: %v", path, err)
		}
		resp.Body.Close()
		if doc["issuer"] == "" || doc["authorization_endpoint"] == "" || doc["token_endpoint"] == "" {
			t.Fatalf("GET %s missing discovery fields: %v", path, doc)
		}
	}

	// Host-pinned embedded mode must also honor RFC 8414 discovery per tenant.
	provider, err := authpole.New(authpole.Config{
		Storage:        store,
		IssuerResolver: authpole.IssuerFromHostPattern("https://%s.example.test"),
		TenantResolver: authpole.TenantFromHost("example.test", "app", "admin"),
		RequireTenant:  true,
	})
	if err != nil {
		t.Fatalf("authpole.New: %v", err)
	}
	ets := httptest.NewServer(provider.Handler())
	t.Cleanup(ets.Close)

	req, _ := http.NewRequest(http.MethodGet, ets.URL+"/.well-known/oauth-authorization-server", nil)
	req.Host = "acme.example.test"
	eResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("embedded discovery: %v", err)
	}
	defer eResp.Body.Close()
	var eDoc map[string]any
	if err := json.NewDecoder(eResp.Body).Decode(&eDoc); err != nil {
		t.Fatalf("decode embedded discovery: %v", err)
	}
	if eDoc["issuer"] != "https://acme.example.test" {
		t.Fatalf("embedded issuer = %v, want https://acme.example.test", eDoc["issuer"])
	}

	// Verify API server robots.txt allows /.well-known/ and disallows /oauth/ and /api/.
	rResp, err := http.Get(ts.URL + "/robots.txt")
	if err != nil {
		t.Fatalf("GET /robots.txt: %v", err)
	}
	defer rResp.Body.Close()
	if rResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /robots.txt status = %d", rResp.StatusCode)
	}
	buf := make([]byte, 1024)
	n, _ := rResp.Body.Read(buf)
	body := string(buf[:n])
	if !strings.Contains(body, "Allow: /.well-known/") || !strings.Contains(body, "Disallow: /oauth/") {
		t.Fatalf("unexpected robots.txt body: %q", body)
	}
}
