package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/authpole/authpole/pkg/cache"
	"github.com/authpole/authpole/pkg/crypto"
	"github.com/authpole/authpole/pkg/idp"
	"github.com/authpole/authpole/pkg/models"
	"github.com/authpole/authpole/pkg/storage"
)

type OIDCHandler struct {
	storage storage.Storage
	cache   *cache.MemoryCache
	engine  *idp.IDPEngine
	admin   *AdminHandler
}

func NewOIDCHandler(store storage.Storage, c *cache.MemoryCache, eng *idp.IDPEngine, admin *AdminHandler) *OIDCHandler {
	return &OIDCHandler{
		storage: store,
		cache:   c,
		engine:  eng,
		admin:   admin,
	}
}

func (h *OIDCHandler) computeServerBaseURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s", scheme, r.Host)
}

func oidcOrgFromRequest(r *http.Request) string {
	if orgID := r.Header.Get("X-Organization-ID"); orgID != "" {
		return orgID
	}
	if orgID := r.Header.Get("X-Tenant-ID"); orgID != "" {
		return orgID
	}
	if orgID := r.URL.Query().Get("organization"); orgID != "" {
		return orgID
	}
	if orgID := r.URL.Query().Get("tenant"); orgID != "" {
		return orgID
	}
	return "default"
}

func (h *OIDCHandler) supportedScopesForOrg(ctx context.Context, orgID string) []string {
	scopes := []string{"openid", "profile", "email"}
	seen := map[string]bool{
		"openid":  true,
		"profile": true,
		"email":   true,
	}

	list, err := h.storage.List(ctx, fmt.Sprintf("organizations/%s/apps/", orgID))
	if err != nil {
		return scopes
	}

	var extra []string
	for _, rec := range list {
		var app models.Application
		if json.Unmarshal(rec.Data, &app) != nil {
			continue
		}
		for _, s := range models.NormalizeScopes(app.Scopes) {
			if s == "*" || seen[s] {
				continue
			}
			seen[s] = true
			extra = append(extra, s)
		}
	}
	sort.Strings(extra)
	return append(scopes, extra...)
}

// WellKnownConfig handles standard OIDC Discovery endpoint: /.well-known/openid-configuration
func (h *OIDCHandler) WellKnownConfig(w http.ResponseWriter, r *http.Request) {
	if h.admin != nil && h.admin.EnableCORS(w, r) {
		return
	}

	orgID := oidcOrgFromRequest(r)

	// The issuer comes from the engine's resolver, not a literal. It MUST be the
	// exact string minted into tokens and the origin that serves this document, or
	// every conformant client will reject the tokens after validating discovery.
	issuer := h.engine.IssuerFor(orgID)
	base := h.computeServerBaseURL(r)

	orgPrefix := ""
	if r.Header.Get("X-Organization-ID") == "" && r.Header.Get("X-Tenant-ID") == "" {
		if strings.HasPrefix(r.URL.Path, "/organizations/") || strings.HasPrefix(r.URL.Path, "/tenants/") || orgID != "default" {
			orgPrefix = fmt.Sprintf("/organizations/%s", orgID)
		}
	}

	config := map[string]interface{}{
		"issuer":                                issuer,
		"authorization_endpoint":                base + orgPrefix + "/oauth/v2/authorize",
		"token_endpoint":                        base + orgPrefix + "/oauth/v2/token",
		"userinfo_endpoint":                     base + orgPrefix + "/oauth/v2/userinfo",
		"jwks_uri":                              fmt.Sprintf("%s/organizations/%s/.well-known/jwks.json", base, orgID),
		"introspection_endpoint":                base + "/oauth/v2/introspect",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		// Advertising PKCE is not cosmetic: SPA libraries read this list to decide
		// whether to send a code challenge at all, and omitting it makes a compliant
		// client silently skip PKCE.
		"code_challenge_methods_supported": []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{
			"none", "client_secret_post", "client_secret_basic",
		},
		"scopes_supported": h.supportedScopesForOrg(r.Context(), orgID),
		"claims_supported": []string{
			"sub", "iss", "aud", "exp", "iat", "nbf", "jti", "nonce",
			"token_use", "email", "name", "preferred_username",
			"organization_id", "app_id", "scope",
			"roles", "groups", "teams", "custom_claims",
		},
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(config)
}

// JWKS handles standard JSON Web Key Set endpoint: /.well-known/jwks.json and /organizations/{organization}/.well-known/jwks.json
func (h *OIDCHandler) JWKS(w http.ResponseWriter, r *http.Request) {
	if h.admin != nil && h.admin.EnableCORS(w, r) {
		return
	}

	orgID := oidcOrgFromRequest(r)
	appID := r.URL.Query().Get("app_id")

	// Check cache
	cachedJWKS, found := h.cache.GetJWKS(orgID, appID)
	if found {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(cachedJWKS)
		return
	}

	// Fetch keys from storage
	list, err := h.storage.List(r.Context(), fmt.Sprintf("organizations/%s/keys/", orgID))
	var keys []*models.SigningKey
	if err == nil {
		for _, rec := range list {
			var k models.SigningKey
			if err := json.Unmarshal(rec.Data, &k); err == nil && k.Active {
				if appID == "" || k.AppID == "" || k.AppID == appID {
					keys = append(keys, &k)
				}
			}
		}
	}

	if len(keys) == 0 {
		// Generate key if none exists
		newKey, err := crypto.GenerateRSAKeyPair(orgID, appID)
		if err == nil {
			keyBytes, _ := json.Marshal(newKey)
			_, _ = h.storage.Put(r.Context(), storage.KeyPairKey(orgID, newKey.ID), keyBytes, "")
			keys = append(keys, newKey)
		}
	}

	jwksBytes, err := crypto.BuildJWKS(keys)
	if err != nil {
		http.Error(w, `{"error":"server_error","message":"failed to build JWKS"}`, http.StatusInternalServerError)
		return
	}

	// Cache JWKS payload
	h.cache.SetJWKS(orgID, appID, jwksBytes, 1*time.Minute)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(jwksBytes)
}

// Authorize handles OIDC authorization request: /oauth/v2/authorize
func (h *OIDCHandler) Authorize(w http.ResponseWriter, r *http.Request) {
	if h.admin != nil && h.admin.EnableCORS(w, r) {
		return
	}

	orgID := oidcOrgFromRequest(r)

	clientID := r.URL.Query().Get("client_id")
	redirectURI := r.URL.Query().Get("redirect_uri")
	scope := r.URL.Query().Get("scope")
	state := r.URL.Query().Get("state")
	idpID := r.URL.Query().Get("idp")
	if idpID == "" {
		idpID = r.URL.Query().Get("idp_hint")
	}

	if clientID == "" || redirectURI == "" {
		http.Error(w, `{"error":"invalid_request","message":"missing client_id or redirect_uri"}`, http.StatusBadRequest)
		return
	}

	// response_type is required by RFC 6749 §4.1.1. Only the authorization-code
	// flow is supported: the implicit flow returns tokens in the URL fragment and
	// is retired for exactly the reasons PKCE exists.
	if rt := r.URL.Query().Get("response_type"); rt != "" && rt != "code" {
		http.Error(w, `{"error":"unsupported_response_type","message":"only response_type=code is supported"}`, http.StatusBadRequest)
		return
	}

	serverBaseURL := h.computeServerBaseURL(r)

	redirectURL, err := h.engine.PrepareAuthorization(r.Context(), idp.AuthorizationRequest{
		ServerBaseURL:       serverBaseURL,
		OrganizationID:      orgID,
		ClientID:            clientID,
		RedirectURI:         redirectURI,
		Scope:               scope,
		State:               state,
		IDPID:               idpID,
		CodeChallenge:       r.URL.Query().Get("code_challenge"),
		CodeChallengeMethod: r.URL.Query().Get("code_challenge_method"),
		Nonce:               r.URL.Query().Get("nonce"),
	})
	if err != nil {
		errCode := "invalid_request"
		if errors.Is(err, models.ErrInvalidScope) {
			errCode = "invalid_scope"
		}
		http.Error(w, fmt.Sprintf(`{"error":%q,"message":%q}`, errCode, err.Error()), http.StatusBadRequest)
		return
	}

	http.Redirect(w, r, redirectURL, http.StatusFound)
}

// Token handles OIDC token exchange endpoint: /oauth/v2/token
func (h *OIDCHandler) Token(w http.ResponseWriter, r *http.Request) {
	if h.admin != nil && h.admin.EnableCORS(w, r) {
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"invalid_request","message":"method must be POST"}`, http.StatusMethodNotAllowed)
		return
	}

	_ = r.ParseForm()
	orgID := r.Header.Get("X-Organization-ID")
	if orgID == "" {
		orgID = r.Header.Get("X-Tenant-ID")
	}
	if orgID == "" {
		orgID = r.FormValue("organization")
	}
	if orgID == "" {
		orgID = r.FormValue("tenant")
	}
	if orgID == "" {
		orgID = "default"
	}

	clientID := r.FormValue("client_id")
	clientSecret := r.FormValue("client_secret")
	code := r.FormValue("code")
	redirectURI := r.FormValue("redirect_uri")
	grantType := r.FormValue("grant_type")

	// RFC 6749 §2.3.1 also allows client credentials via HTTP Basic. Accept it so
	// confidential clients using standard libraries interoperate.
	if basicID, basicSecret, ok := r.BasicAuth(); ok {
		if clientID == "" {
			clientID = basicID
		}
		if clientSecret == "" {
			clientSecret = basicSecret
		}
	}

	if clientID == "" {
		http.Error(w, `{"error":"invalid_request","message":"missing client_id"}`, http.StatusBadRequest)
		return
	}
	if grantType == idp.GrantRefreshToken {
		if r.FormValue("refresh_token") == "" {
			http.Error(w, `{"error":"invalid_request","message":"missing refresh_token"}`, http.StatusBadRequest)
			return
		}
	} else if code == "" {
		http.Error(w, `{"error":"invalid_request","message":"missing code"}`, http.StatusBadRequest)
		return
	}

	resp, err := h.engine.ExchangeCodeForToken(r.Context(), idp.TokenRequest{
		GrantType:      grantType,
		OrganizationID: orgID,
		ClientID:       clientID,
		ClientSecret:   clientSecret,
		Code:           code,
		RedirectURI:    redirectURI,
		CodeVerifier:   r.FormValue("code_verifier"),
		RefreshToken:   r.FormValue("refresh_token"),
	})
	if err != nil {
		http.Error(w, fmt.Sprintf(`{"error":"invalid_grant","message":"%s"}`, err.Error()), http.StatusBadRequest)
		return
	}

	// Tokens must never be cached by an intermediary or the browser (RFC 6749 §5.1).
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	_ = json.NewEncoder(w).Encode(resp)
}

// MockLogin handles developer testing mock login page: /oauth/v2/mock_login
func (h *OIDCHandler) MockLogin(w http.ResponseWriter, r *http.Request) {
	if h.admin != nil && h.admin.EnableCORS(w, r) {
		return
	}

	stateID := r.URL.Query().Get("state")

	if r.Method == http.MethodPost {
		_ = r.ParseForm()
		email := r.FormValue("email")
		name := r.FormValue("name")

		claims := &models.AuthClaims{
			Subject:       fmt.Sprintf("usr_%d", time.Now().Unix()),
			Email:         email,
			Name:          name,
			PreferredUser: email,
			OriginalIDP:   "mock_idp",
			Roles:         []string{"user", "developer"},
		}

		redirectURL, err := h.engine.CompleteUpstreamAuthentication(r.Context(), stateID, claims)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, models.ErrAccessDenied) {
				status = http.StatusForbidden
			}
			http.Error(w, fmt.Sprintf("Authentication error: %v", err), status)
			return
		}

		http.Redirect(w, r, redirectURL, http.StatusFound)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Auth Pole — Developer Mock Identity Provider</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #f8f8f5; color: #111418; display: flex; align-items: center; justify-content: center; min-height: 100vh; padding: 24px; }
  .card { background: #ffffff; border: 1px solid rgba(17, 20, 24, 0.12); border-radius: 14px; padding: 32px; width: 100%%; max-width: 390px; box-shadow: 0 12px 28px -12px rgba(17, 20, 24, 0.12); }
  .brand { display: inline-flex; align-items: center; gap: 9px; font-weight: 800; font-size: 0.96rem; letter-spacing: -0.025em; margin-bottom: 18px; }
  .tag { display: inline-block; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.7rem; font-weight: 600; text-transform: uppercase; letter-spacing: 0.06em; color: #0f5257; background: #e6f2f2; border: 1px solid #b6d6d7; padding: 2px 7px; border-radius: 4px; margin-bottom: 10px; }
  h1 { font-size: 1.25rem; font-weight: 800; letter-spacing: -0.025em; margin-bottom: 6px; }
  p { font-size: 0.86rem; color: #525d6b; line-height: 1.5; margin-bottom: 20px; }
  label { display: block; font-size: 0.78rem; font-weight: 600; color: #111418; margin-bottom: 5px; }
  input { width: 100%%; padding: 9px 11px; margin-bottom: 14px; border-radius: 6px; border: 1px solid rgba(17, 20, 24, 0.18); background: #ffffff; color: #111418; font-size: 0.88rem; outline: none; }
  input:focus { border-color: #0f5257; box-shadow: 0 0 0 3px rgba(15, 82, 87, 0.15); }
  button { width: 100%%; padding: 10px 14px; background: #0f5257; border: none; border-radius: 6px; color: #ffffff; font-size: 0.88rem; font-weight: 600; cursor: pointer; }
  button:hover { background: #0a3c40; }
</style>
</head>
<body>
<div class="card">
  <div class="brand">
    <svg width="26" height="26" viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
      <rect width="32" height="32" rx="7" fill="#0F5257"/>
      <rect x="14.25" y="9" width="3.5" height="16.5" rx="1.2" fill="#FFFFFF"/>
      <circle cx="16" cy="8.5" r="2.75" fill="#79D4DA"/>
      <path d="M10.2 12.2a7 7 0 0 0 0 9.6" stroke="#79D4DA" stroke-width="2" stroke-linecap="round"/>
      <path d="M21.8 12.2a7 7 0 0 1 0 9.6" stroke="#79D4DA" stroke-width="2" stroke-linecap="round"/>
    </svg>
    <span>Auth Pole</span>
  </div>
  <div><span class="tag">Local Dev Mock IdP</span></div>
  <h1>Simulate Upstream Sign-In</h1>
  <p>Emit test identity claims through the Auth Pole federation broker without configuring an external OIDC provider.</p>
  <form method="POST">
    <label for="mockEmail">Email Address</label>
    <input id="mockEmail" type="email" name="email" placeholder="developer@acme.com" required />
    <label for="mockName">Full Name</label>
    <input id="mockName" type="text" name="name" placeholder="Alex Engineer" required />
    <button type="submit">Authenticate &amp; Return</button>
  </form>
</div>
</body>
</html>`)
}

func (h *OIDCHandler) Callback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	stateID := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")
	errParam := r.URL.Query().Get("error")

	if errParam != "" {
		errDesc := r.URL.Query().Get("error_description")
		http.Error(w, fmt.Sprintf("Upstream identity provider returned error: %s - %s", errParam, errDesc), http.StatusBadRequest)
		return
	}

	if stateID == "" || code == "" {
		http.Error(w, "Missing state or code query parameter from identity provider callback", http.StatusBadRequest)
		return
	}

	serverBaseURL := h.computeServerBaseURL(r)
	redirectURL, err := h.engine.ProcessUpstreamCallback(ctx, serverBaseURL, stateID, code)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, models.ErrAccessDenied) {
			status = http.StatusForbidden
		}
		http.Error(w, fmt.Sprintf("Authentication failed: %v", err), status)
		return
	}

	http.Redirect(w, r, redirectURL, http.StatusFound)
}
