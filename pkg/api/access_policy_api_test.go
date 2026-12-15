package api_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/authpole/authpole/pkg/api"
	"github.com/authpole/authpole/pkg/cache"
	"github.com/authpole/authpole/pkg/models"
	"github.com/authpole/authpole/pkg/storage"
)

func TestAppScopesAndAccessPolicyAPIFlow(t *testing.T) {
	c := newAdminClient(t)

	// 1. Invalid access policy rules are rejected on save.
	status, body := c.do(http.MethodPost, "/api/v1/apps",
		`{"id":"bad_mode","access_policy":{"match_mode":"xor","allowed_users":["a@b.com"]}}`, nil)
	if status != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid match_mode, got %d: %s", status, body)
	}

	status, body = c.do(http.MethodPost, "/api/v1/apps",
		`{"id":"empty_claim","access_policy":{"required_claims":{"department":[]}}}`, nil)
	if status != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty required_claims values, got %d: %s", status, body)
	}

	// 2. Create an app with scopes and an access policy.
	appPayload := `{
		"id": "orders_portal",
		"name": "Orders Portal",
		"public": true,
		"redirect_uris": ["https://orders.acme.test/callback"],
		"allowed_idps": ["mock_idp"],
		"scopes": ["openid profile", "read:orders", "read:orders"],
		"access_policy": {
			"enabled": true,
			"allowed_users": ["allowed@acme.test"]
		}
	}`
	status, body = c.do(http.MethodPost, "/api/v1/apps", appPayload, nil)
	if status != http.StatusOK {
		t.Fatalf("create app = %d: %s", status, body)
	}
	var saved models.Application
	_ = json.Unmarshal(body, &saved)
	if len(saved.Scopes) != 3 || saved.Scopes[2] != "read:orders" {
		t.Fatalf("expected normalized deduplicated scopes [openid profile read:orders], got %v", saved.Scopes)
	}

	// 3. Discovery advertises the app's custom scope in scopes_supported.
	status, discBody := c.do(http.MethodGet, "/organizations/acme/.well-known/openid-configuration", "", nil)
	if status != http.StatusOK {
		t.Fatalf("discovery = %d: %s", status, discBody)
	}
	var disc map[string]any
	_ = json.Unmarshal(discBody, &disc)
	scopesRaw, _ := disc["scopes_supported"].([]any)
	foundOrdersScope := false
	for _, s := range scopesRaw {
		if s == "read:orders" {
			foundOrdersScope = true
		}
	}
	if !foundOrdersScope {
		t.Fatalf("expected discovery scopes_supported to include read:orders, got %v", scopesRaw)
	}
}

func TestOIDCAuthorizeScopeAndCallbackPolicyHTTPResponses(t *testing.T) {
	store, err := storage.NewMemoryStorage()
	if err != nil {
		t.Fatalf("memory storage: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	srv := api.NewServer(store, cache.NewMemoryCache())
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	srv.IDPEngine().SetIssuerResolver(func(orgID string) string {
		return ts.URL + "/organizations/" + orgID
	})

	ctx := t.Context()
	app := &models.Application{
		ID:             "billing_app",
		OrganizationID: "acme",
		Name:           "Billing App",
		ClientID:       "billing_app",
		RedirectURIs:   []string{"https://billing.acme.test/callback"},
		AllowedIDPs:    []string{"mock_idp"},
		Scopes:         []string{"openid", "profile", "read:invoices"},
		Public:         true,
		AccessPolicy: &models.AccessPolicy{
			AllowedUsers: []string{"allowed@acme.test"},
		},
	}
	appBytes, _ := json.Marshal(app)
	_, _ = store.Put(ctx, storage.AppKey("acme", "billing_app"), appBytes, "")

	mockIDP := &models.IdentityProvider{
		ID:             "mock_idp",
		OrganizationID: "acme",
		Name:           "Mock IDP",
		Type:           "mock",
		ClientID:       "mock",
		AuthorizeURL:   ts.URL + "/oauth/v2/mock_login",
		Enabled:        true,
	}
	idpBytes, _ := json.Marshal(mockIDP)
	_, _ = store.Put(ctx, storage.IDPKey("acme", "mock_idp"), idpBytes, "")

	verifier := "billing-pkce-verifier-with-sufficient-entropy-0123456789"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	noRedirect := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. Unauthorized scope returns 400 invalid_scope.
	badQ := url.Values{
		"client_id":             {"billing_app"},
		"redirect_uri":          {"https://billing.acme.test/callback"},
		"response_type":         {"code"},
		"scope":                 {"openid delete:invoices"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	badResp, err := noRedirect.Get(ts.URL + "/organizations/acme/oauth/v2/authorize?" + badQ.Encode())
	if err != nil {
		t.Fatalf("authorize bad scope: %v", err)
	}
	defer badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on unauthorized scope, got %d", badResp.StatusCode)
	}
	var errPayload map[string]string
	_ = json.NewDecoder(badResp.Body).Decode(&errPayload)
	if errPayload["error"] != "invalid_scope" {
		t.Fatalf("expected invalid_scope error code, got %v", errPayload)
	}

	// 2. Denied user gets 403 Forbidden at mock_login.
	goodQ := url.Values{
		"client_id":             {"billing_app"},
		"redirect_uri":          {"https://billing.acme.test/callback"},
		"response_type":         {"code"},
		"scope":                 {"openid read:invoices"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	authResp1, _ := noRedirect.Get(ts.URL + "/organizations/acme/oauth/v2/authorize?" + goodQ.Encode())
	loc1, _ := url.Parse(authResp1.Header.Get("Location"))
	authResp1.Body.Close()

	deniedResp, err := noRedirect.PostForm(ts.URL+"/oauth/v2/mock_login?state="+url.QueryEscape(loc1.Query().Get("state")), url.Values{
		"email": {"blocked@acme.test"},
		"name":  {"Blocked User"},
	})
	if err != nil {
		t.Fatalf("mock_login denied: %v", err)
	}
	deniedResp.Body.Close()
	if deniedResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for denied user, got %d", deniedResp.StatusCode)
	}

	// 3. Allowed user succeeds and can validate token with X-Required-Scopes.
	authResp2, _ := noRedirect.Get(ts.URL + "/organizations/acme/oauth/v2/authorize?" + goodQ.Encode())
	loc2, _ := url.Parse(authResp2.Header.Get("Location"))
	authResp2.Body.Close()

	okLogin, _ := noRedirect.PostForm(ts.URL+"/oauth/v2/mock_login?state="+url.QueryEscape(loc2.Query().Get("state")), url.Values{
		"email": {"allowed@acme.test"},
		"name":  {"Allowed User"},
	})
	cbLoc, _ := url.Parse(okLogin.Header.Get("Location"))
	okLogin.Body.Close()
	if okLogin.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 for allowed user, got %d", okLogin.StatusCode)
	}

	tokResp, err := http.PostForm(ts.URL+"/organizations/acme/oauth/v2/token", url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {cbLoc.Query().Get("code")},
		"redirect_uri":  {"https://billing.acme.test/callback"},
		"client_id":     {"billing_app"},
		"code_verifier": {verifier},
	})
	if err != nil {
		t.Fatalf("token exchange: %v", err)
	}
	defer tokResp.Body.Close()
	var tok struct {
		AccessToken string `json:"access_token"`
		Scope       string `json:"scope"`
	}
	_ = json.NewDecoder(tokResp.Body).Decode(&tok)
	if tok.Scope != "openid read:invoices" {
		t.Fatalf("expected granted scope %q, got %q", "openid read:invoices", tok.Scope)
	}

	// Validate with matching required scope -> 200 OK.
	valReq1, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/auth/validate", nil)
	valReq1.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	valReq1.Header.Set("X-Organization-ID", "acme")
	valReq1.Header.Set("X-Expected-Audience", "billing_app")
	valReq1.Header.Set("X-Required-Scopes", "read:invoices")
	valResp1, err := http.DefaultClient.Do(valReq1)
	if err != nil {
		t.Fatalf("validate ok: %v", err)
	}
	valResp1.Body.Close()
	if valResp1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 when required scope present, got %d", valResp1.StatusCode)
	}

	// Validate with missing required scope -> 403 Forbidden.
	valReq2, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/auth/validate", nil)
	valReq2.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	valReq2.Header.Set("X-Organization-ID", "acme")
	valReq2.Header.Set("X-Expected-Audience", "billing_app")
	valReq2.Header.Set("X-Required-Scopes", "read:invoices write:invoices")
	valResp2, err := http.DefaultClient.Do(valReq2)
	if err != nil {
		t.Fatalf("validate missing scope: %v", err)
	}
	valResp2.Body.Close()
	if valResp2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when required scope missing, got %d", valResp2.StatusCode)
	}
}
