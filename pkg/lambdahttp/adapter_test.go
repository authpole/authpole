package lambdahttp_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/authpole/authpole/pkg/api"
	"github.com/authpole/authpole/pkg/cache"
	"github.com/authpole/authpole/pkg/lambdahttp"
	"github.com/authpole/authpole/pkg/models"
	"github.com/authpole/authpole/pkg/storage"
	"github.com/aws/aws-lambda-go/events"
)

func TestLambdaAdapterEndToEndOIDCFlow(t *testing.T) {
	store, err := storage.NewMemoryStorage()
	if err != nil {
		t.Fatalf("memory storage: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	ctx := context.Background()
	appBytes, _ := json.Marshal(&models.Application{
		ID:             "spa_app",
		OrganizationID: "acme",
		Name:           "SPA App",
		ClientID:       "spa_app",
		RedirectURIs:   []string{"https://app.acme.test/callback"},
		AllowedOrigins: []string{"https://app.acme.test"},
		AllowedIDPs:    []string{"mock_idp"},
		Scopes:         []string{"openid", "profile", "email"},
		Public:         true,
	})
	if _, err := store.Put(ctx, storage.AppKey("acme", "spa_app"), appBytes, ""); err != nil {
		t.Fatalf("seed app: %v", err)
	}

	idpBytes, _ := json.Marshal(&models.IdentityProvider{
		ID:             "mock_idp",
		OrganizationID: "acme",
		Name:           "Mock IDP",
		Type:           "mock",
		ClientID:       "mock",
		AuthorizeURL:   "https://access.authpole.com/oauth/v2/mock_login",
		Enabled:        true,
	})
	if _, err := store.Put(ctx, storage.IDPKey("acme", "mock_idp"), idpBytes, ""); err != nil {
		t.Fatalf("seed idp: %v", err)
	}

	srv := api.NewServer(store, cache.NewMemoryCache())
	handler := lambdahttp.NewHandler(srv)

	// 1. Health check
	healthResp, err := handler(ctx, events.APIGatewayV2HTTPRequest{
		RawPath: "/healthz",
		RequestContext: events.APIGatewayV2HTTPRequestContext{
			DomainName: "access.authpole.com",
			HTTP:       events.APIGatewayV2HTTPRequestContextHTTPDescription{Method: http.MethodGet},
		},
	})
	if err != nil {
		t.Fatalf("healthz error: %v", err)
	}
	if healthResp.StatusCode != http.StatusOK {
		t.Fatalf("healthz status = %d", healthResp.StatusCode)
	}

	// 2. OIDC Discovery must reflect custom domain & https scheme
	discResp, err := handler(ctx, events.APIGatewayV2HTTPRequest{
		RawPath: "/organizations/acme/.well-known/openid-configuration",
		Headers: map[string]string{"host": "access.authpole.com"},
		RequestContext: events.APIGatewayV2HTTPRequestContext{
			DomainName: "access.authpole.com",
			HTTP:       events.APIGatewayV2HTTPRequestContextHTTPDescription{Method: http.MethodGet},
		},
	})
	if err != nil {
		t.Fatalf("discovery error: %v", err)
	}
	if discResp.StatusCode != http.StatusOK {
		t.Fatalf("discovery status = %d, body = %s", discResp.StatusCode, discResp.Body)
	}
	var disc map[string]any
	if err := json.Unmarshal([]byte(discResp.Body), &disc); err != nil {
		t.Fatalf("unmarshal discovery: %v", err)
	}
	if disc["authorization_endpoint"] != "https://access.authpole.com/organizations/acme/oauth/v2/authorize" {
		t.Fatalf("unexpected authorization_endpoint: %v", disc["authorization_endpoint"])
	}
	if disc["token_endpoint"] != "https://access.authpole.com/organizations/acme/oauth/v2/token" {
		t.Fatalf("unexpected token_endpoint: %v", disc["token_endpoint"])
	}

	// 3. Authorize -> 302 redirect to mock_login with internal state
	verifier := "lambda-pkce-verifier-with-sufficient-entropy-0123456789abcdef"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	authQ := url.Values{
		"client_id":             {"spa_app"},
		"redirect_uri":          {"https://app.acme.test/callback"},
		"response_type":         {"code"},
		"scope":                 {"openid profile email"},
		"state":                 {"client-state-42"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	authResp, err := handler(ctx, events.APIGatewayV2HTTPRequest{
		RawPath:        "/organizations/acme/oauth/v2/authorize",
		RawQueryString: authQ.Encode(),
		Headers:        map[string]string{"host": "access.authpole.com"},
		RequestContext: events.APIGatewayV2HTTPRequestContext{
			DomainName: "access.authpole.com",
			HTTP:       events.APIGatewayV2HTTPRequestContextHTTPDescription{Method: http.MethodGet},
		},
	})
	if err != nil {
		t.Fatalf("authorize error: %v", err)
	}
	if authResp.StatusCode != http.StatusFound {
		t.Fatalf("authorize status = %d, body = %s", authResp.StatusCode, authResp.Body)
	}
	loc, err := url.Parse(authResp.Headers["Location"])
	if err != nil {
		t.Fatalf("parse Location: %v", err)
	}
	internalState := loc.Query().Get("state")
	if internalState == "" {
		t.Fatalf("expected internal state in Location %q", authResp.Headers["Location"])
	}

	// 4. Complete mock login via base64-encoded form POST (as API Gateway v2 may deliver)
	// Use a SECOND independent api.Server sharing the same store to simulate a different Lambda instance!
	srv2 := api.NewServer(store, cache.NewMemoryCache())
	handler2 := lambdahttp.NewHandler(srv2)

	mockBody := url.Values{"email": {"user@acme.test"}, "name": {"Acme User"}}.Encode()
	mockResp, err := handler2(ctx, events.APIGatewayV2HTTPRequest{
		RawPath:        "/oauth/v2/mock_login",
		RawQueryString: "state=" + url.QueryEscape(internalState),
		Headers: map[string]string{
			"host":         "access.authpole.com",
			"content-type": "application/x-www-form-urlencoded",
		},
		Body:            base64.StdEncoding.EncodeToString([]byte(mockBody)),
		IsBase64Encoded: true,
		RequestContext: events.APIGatewayV2HTTPRequestContext{
			DomainName: "access.authpole.com",
			HTTP:       events.APIGatewayV2HTTPRequestContextHTTPDescription{Method: http.MethodPost},
		},
	})
	if err != nil {
		t.Fatalf("mock_login error: %v", err)
	}
	if mockResp.StatusCode != http.StatusFound {
		t.Fatalf("mock_login status = %d, body = %s", mockResp.StatusCode, mockResp.Body)
	}
	cbLoc, err := url.Parse(mockResp.Headers["Location"])
	if err != nil {
		t.Fatalf("parse callback Location: %v", err)
	}
	code := cbLoc.Query().Get("code")
	if code == "" {
		t.Fatal("expected authorization code")
	}

	// 5. Exchange authorization code on a THIRD cold Lambda instance with CORS Origin header
	srv3 := api.NewServer(store, cache.NewMemoryCache())
	handler3 := lambdahttp.NewHandler(srv3)

	// 5a. CORS preflight OPTIONS must pass through to Auth Pole's per-app origin check
	preflightResp, err := handler3(ctx, events.APIGatewayV2HTTPRequest{
		RawPath: "/organizations/acme/oauth/v2/token",
		Headers: map[string]string{
			"host":   "access.authpole.com",
			"origin": "https://app.acme.test",
		},
		RequestContext: events.APIGatewayV2HTTPRequestContext{
			DomainName: "access.authpole.com",
			HTTP:       events.APIGatewayV2HTTPRequestContextHTTPDescription{Method: http.MethodOptions},
		},
	})
	if err != nil {
		t.Fatalf("preflight error: %v", err)
	}
	if preflightResp.StatusCode != http.StatusNoContent {
		t.Fatalf("preflight status = %d", preflightResp.StatusCode)
	}
	if preflightResp.Headers["Access-Control-Allow-Origin"] != "https://app.acme.test" {
		t.Fatalf("unexpected preflight CORS origin: %q", preflightResp.Headers["Access-Control-Allow-Origin"])
	}

	// 5b. Exchange authorization code on the third cold Lambda instance
	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"https://app.acme.test/callback"},
		"client_id":     {"spa_app"},
		"code_verifier": {verifier},
	}.Encode()
	tokResp, err := handler3(ctx, events.APIGatewayV2HTTPRequest{
		RawPath: "/organizations/acme/oauth/v2/token",
		Headers: map[string]string{
			"host":         "access.authpole.com",
			"content-type": "application/x-www-form-urlencoded",
			"origin":       "https://app.acme.test",
		},
		Body: tokForm,
		RequestContext: events.APIGatewayV2HTTPRequestContext{
			DomainName: "access.authpole.com",
			HTTP:       events.APIGatewayV2HTTPRequestContextHTTPDescription{Method: http.MethodPost},
		},
	})
	if err != nil {
		t.Fatalf("token error: %v", err)
	}
	if tokResp.StatusCode != http.StatusOK {
		t.Fatalf("token status = %d, body = %s", tokResp.StatusCode, tokResp.Body)
	}

	var tok struct {
		AccessToken  string `json:"access_token"`
		IDToken      string `json:"id_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal([]byte(tokResp.Body), &tok); err != nil {
		t.Fatalf("unmarshal token: %v", err)
	}
	if tok.AccessToken == "" || tok.IDToken == "" || tok.RefreshToken == "" {
		t.Fatalf("missing tokens in response: %+v", tok)
	}

	// 6. Validate token on a FOURTH cold Lambda instance (proving on-demand key load from storage)
	srv4 := api.NewServer(store, cache.NewMemoryCache())
	handler4 := lambdahttp.NewHandler(srv4)

	valResp, err := handler4(ctx, events.APIGatewayV2HTTPRequest{
		RawPath: "/api/v1/auth/validate",
		Headers: map[string]string{
			"host":                "access.authpole.com",
			"authorization":       "Bearer " + tok.AccessToken,
			"x-organization-id":   "acme",
			"x-expected-audience": "spa_app",
		},
		RequestContext: events.APIGatewayV2HTTPRequestContext{
			DomainName: "access.authpole.com",
			HTTP:       events.APIGatewayV2HTTPRequestContextHTTPDescription{Method: http.MethodGet},
		},
	})
	if err != nil {
		t.Fatalf("validate error: %v", err)
	}
	if valResp.StatusCode != http.StatusOK {
		t.Fatalf("validate status = %d, body = %s", valResp.StatusCode, valResp.Body)
	}
	if !strings.Contains(valResp.Body, `"valid":true`) {
		t.Fatalf("unexpected validate response: %s", valResp.Body)
	}
}

func TestLambdaAdapterCookiesAndHeaders(t *testing.T) {
	handler := lambdahttp.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "a=1; b=2" {
			t.Errorf("Cookie header = %q, want %q", r.Header.Get("Cookie"), "a=1; b=2")
		}
		http.SetCookie(w, &http.Cookie{Name: "c1", Value: "v1", Path: "/"})
		http.SetCookie(w, &http.Cookie{Name: "c2", Value: "v2", Path: "/"})
		w.Header().Add("Vary", "Origin")
		w.Header().Add("Vary", "Accept-Encoding")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))

	resp, err := handler(context.Background(), events.APIGatewayV2HTTPRequest{
		RawPath: "/test",
		Cookies: []string{"a=1", "b=2"},
		RequestContext: events.APIGatewayV2HTTPRequestContext{
			HTTP: events.APIGatewayV2HTTPRequestContextHTTPDescription{Method: http.MethodGet},
		},
	})
	if err != nil {
		t.Fatalf("handler error: %v", err)
	}
	if len(resp.Cookies) != 2 {
		t.Fatalf("expected 2 Set-Cookie entries, got %v", resp.Cookies)
	}
	if _, hasSetCookieHeader := resp.Headers["Set-Cookie"]; hasSetCookieHeader {
		t.Fatal("Set-Cookie should be in Cookies, not Headers")
	}
	if resp.Headers["Vary"] != "Origin, Accept-Encoding" {
		t.Fatalf("Vary = %q", resp.Headers["Vary"])
	}
}
