package idp_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/authpole/authpole/pkg/cache"
	"github.com/authpole/authpole/pkg/crypto"
	"github.com/authpole/authpole/pkg/idp"
	"github.com/authpole/authpole/pkg/models"
	"github.com/authpole/authpole/pkg/storage"
)

func seedTokenProfile(t *testing.T, store storage.Storage, p *models.TokenProfile) {
	t.Helper()
	payload, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal profile: %v", err)
	}
	if _, err := store.Put(context.Background(), storage.TokenProfileKey(p.OrganizationID, p.ID), payload, ""); err != nil {
		t.Fatalf("put profile: %v", err)
	}
}

func TestTokenProfileControlsLifetimesAndRefresh(t *testing.T) {
	engine, store := newEngine(t)

	profile := &models.TokenProfile{
		ID:                             "custom_2h",
		OrganizationID:                 "acme",
		Name:                           "Two Hour Access",
		AccessTokenTTLSeconds:          2 * 3600,
		IDTokenTTLSeconds:              1 * 3600,
		RefreshTokenEnabled:            true,
		RefreshTokenTTLSeconds:         7 * 24 * 3600,
		RefreshTokenMaxLifetimeSeconds: 30 * 24 * 3600,
	}
	seedTokenProfile(t, store, profile)

	app := publicApp()
	app.TokenProfileID = profile.ID
	seedApp(t, store, app)

	code := completeLogin(t, engine)
	resp, err := engine.ExchangeCodeForToken(context.Background(), idp.TokenRequest{
		GrantType:      idp.GrantAuthorizationCode,
		OrganizationID: "acme",
		ClientID:       "spa-client",
		Code:           code,
		RedirectURI:    "https://spa.example.test/callback",
		CodeVerifier:   verifier,
	})
	if err != nil {
		t.Fatalf("token exchange failed: %v", err)
	}

	if resp.ExpiresIn != 2*3600 {
		t.Fatalf("expires_in = %d, want %d", resp.ExpiresIn, 2*3600)
	}
	if resp.RefreshToken == "" {
		t.Fatal("expected refresh_token when refresh_token_enabled=true")
	}
	if resp.RefreshTokenExpiresIn < 7*24*3600-5 || resp.RefreshTokenExpiresIn > 7*24*3600 {
		t.Fatalf("refresh_token_expires_in = %d, want ~%d", resp.RefreshTokenExpiresIn, 7*24*3600)
	}

	keys, err := engine.SigningKeys(context.Background(), "acme", "app_spa")
	if err != nil {
		t.Fatalf("signing keys: %v", err)
	}
	access, err := crypto.VerifyJWTWithOptions(resp.AccessToken, keys, crypto.VerifyOptions{
		ExpectedIssuer:   "https://acme.example.test",
		ExpectedAudience: "spa-client",
		ExpectedTokenUse: models.TokenUseAccess,
	})
	if err != nil {
		t.Fatalf("verify access token: %v", err)
	}
	if ttl := access.ExpiresAt - access.IssuedAt; ttl != 2*3600 {
		t.Fatalf("access token exp-iat = %d, want %d", ttl, 2*3600)
	}

	idClaims, err := crypto.VerifyJWTWithOptions(resp.IDToken, keys, crypto.VerifyOptions{
		ExpectedIssuer:   "https://acme.example.test",
		ExpectedAudience: "spa-client",
		ExpectedTokenUse: models.TokenUseID,
	})
	if err != nil {
		t.Fatalf("verify id token: %v", err)
	}
	if ttl := idClaims.ExpiresAt - idClaims.IssuedAt; ttl != 1*3600 {
		t.Fatalf("id token exp-iat = %d, want %d", ttl, 1*3600)
	}
}

func TestTokenProfileDisablesRefreshTokens(t *testing.T) {
	store, err := storage.NewMemoryStorage()
	if err != nil {
		t.Fatalf("memory storage: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	c := cache.NewMemoryCache()
	engine := idp.NewIDPEngine(store, c)
	engine.SetIssuerResolver(func(orgID string) string { return "https://" + orgID + ".example.test" })

	profile := &models.TokenProfile{
		ID:                    "no_refresh",
		OrganizationID:        "acme",
		Name:                  "No Refresh",
		AccessTokenTTLSeconds: 600,
		IDTokenTTLSeconds:     600,
		RefreshTokenEnabled:   false,
	}
	seedTokenProfile(t, store, profile)

	app := publicApp()
	app.TokenProfileID = profile.ID
	seedApp(t, store, app)

	code := completeLogin(t, engine)
	resp, err := engine.ExchangeCodeForToken(context.Background(), idp.TokenRequest{
		GrantType:      idp.GrantAuthorizationCode,
		OrganizationID: "acme",
		ClientID:       "spa-client",
		Code:           code,
		RedirectURI:    "https://spa.example.test/callback",
		CodeVerifier:   verifier,
	})
	if err != nil {
		t.Fatalf("token exchange failed: %v", err)
	}
	if resp.RefreshToken != "" || resp.RefreshTokenExpiresIn != 0 {
		t.Fatalf("expected no refresh token when disabled, got token=%q expires_in=%d", resp.RefreshToken, resp.RefreshTokenExpiresIn)
	}
}

func TestDisablingRefreshOnProfileBlocksExistingRefreshTokens(t *testing.T) {
	store, err := storage.NewMemoryStorage()
	if err != nil {
		t.Fatalf("memory storage: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	c := cache.NewMemoryCache()
	engine := idp.NewIDPEngine(store, c)
	engine.SetIssuerResolver(func(orgID string) string { return "https://" + orgID + ".example.test" })

	profile := &models.TokenProfile{
		ID:                     "toggleable",
		OrganizationID:         "acme",
		Name:                   "Toggleable",
		AccessTokenTTLSeconds:  900,
		IDTokenTTLSeconds:      900,
		RefreshTokenEnabled:    true,
		RefreshTokenTTLSeconds: 3600,
	}
	seedTokenProfile(t, store, profile)

	app := publicApp()
	app.TokenProfileID = profile.ID
	seedApp(t, store, app)

	code := completeLogin(t, engine)
	first, err := engine.ExchangeCodeForToken(context.Background(), idp.TokenRequest{
		GrantType:      idp.GrantAuthorizationCode,
		OrganizationID: "acme",
		ClientID:       "spa-client",
		Code:           code,
		RedirectURI:    "https://spa.example.test/callback",
		CodeVerifier:   verifier,
	})
	if err != nil {
		t.Fatalf("initial exchange failed: %v", err)
	}

	// Admin disables refresh tokens on the profile and invalidates cache.
	profile.RefreshTokenEnabled = false
	profile.RefreshTokenTTLSeconds = 0
	seedTokenProfile(t, store, profile)
	c.InvalidateTokenProfile("acme", profile.ID)

	_, err = engine.ExchangeCodeForToken(context.Background(), idp.TokenRequest{
		GrantType:      idp.GrantRefreshToken,
		OrganizationID: "acme",
		ClientID:       "spa-client",
		RefreshToken:   first.RefreshToken,
	})
	if err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("expected refresh to fail as disabled, got: %v", err)
	}
}

func TestRefreshTokenMaxLifetimeEnforcedAcrossRotations(t *testing.T) {
	store, err := storage.NewMemoryStorage()
	if err != nil {
		t.Fatalf("memory storage: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	c := cache.NewMemoryCache()
	engine := idp.NewIDPEngine(store, c)
	engine.SetIssuerResolver(func(orgID string) string { return "https://" + orgID + ".example.test" })

	profile := &models.TokenProfile{
		ID:                             "capped",
		OrganizationID:                 "acme",
		Name:                           "Capped Session",
		AccessTokenTTLSeconds:          900,
		IDTokenTTLSeconds:              900,
		RefreshTokenEnabled:            true,
		RefreshTokenTTLSeconds:         3600,
		RefreshTokenMaxLifetimeSeconds: 7200,
	}
	seedTokenProfile(t, store, profile)

	app := publicApp()
	app.TokenProfileID = profile.ID
	seedApp(t, store, app)

	// Persist a refresh token whose family started 3 hours ago (> 2h max lifetime),
	// even though the token itself was rotated 1 minute ago.
	now := time.Now()
	rt := &idp.RefreshToken{
		Token:           "rt_aged_family",
		OrganizationID:  "acme",
		AppID:           app.ID,
		ClientID:        app.ClientID,
		Subject:         "mock_user_1",
		Scope:           "openid",
		Claims:          &models.AuthClaims{Subject: "mock_user_1"},
		FamilyID:        "rtf_aged",
		FamilyCreatedAt: now.Add(-3 * time.Hour),
		CreatedAt:       now.Add(-1 * time.Minute),
		ExpiresAt:       now.Add(59 * time.Minute),
	}
	payload, _ := json.Marshal(rt)
	if _, err := store.Put(context.Background(), storage.RefreshTokenKey(rt.Token), payload, ""); err != nil {
		t.Fatalf("put refresh token: %v", err)
	}

	_, err = engine.ExchangeCodeForToken(context.Background(), idp.TokenRequest{
		GrantType:      idp.GrantRefreshToken,
		OrganizationID: "acme",
		ClientID:       "spa-client",
		RefreshToken:   rt.Token,
	})
	if err == nil || !strings.Contains(err.Error(), "maximum lifetime") {
		t.Fatalf("expected max-lifetime error, got: %v", err)
	}
}

func TestMissingTokenProfileFailsClosed(t *testing.T) {
	engine, store := newEngine(t)

	app := publicApp()
	app.TokenProfileID = "deleted_profile"
	seedApp(t, store, app)

	code := completeLogin(t, engine)
	_, err := engine.ExchangeCodeForToken(context.Background(), idp.TokenRequest{
		GrantType:      idp.GrantAuthorizationCode,
		OrganizationID: "acme",
		ClientID:       "spa-client",
		Code:           code,
		RedirectURI:    "https://spa.example.test/callback",
		CodeVerifier:   verifier,
	})
	if err == nil || !strings.Contains(err.Error(), "deleted_profile") {
		t.Fatalf("expected fail-closed error mentioning missing profile, got: %v", err)
	}
}
