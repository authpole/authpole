package idp_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/authpole/authpole/pkg/crypto"
	"github.com/authpole/authpole/pkg/idp"
	"github.com/authpole/authpole/pkg/models"
	"github.com/authpole/authpole/pkg/storage"
)

func boolPtr(v bool) *bool { return &v }

func saveApp(t *testing.T, store storage.Storage, app *models.Application) {
	t.Helper()
	payload, err := json.Marshal(app)
	if err != nil {
		t.Fatalf("encode app: %v", err)
	}
	if _, err := store.Put(context.Background(), storage.AppKey(app.OrganizationID, app.ClientID), payload, ""); err != nil {
		t.Fatalf("save app: %v", err)
	}
}

func TestAppScopesEnforcementAndDefaults(t *testing.T) {
	engine, store := newEngine(t)
	app := publicApp()
	app.Scopes = []string{"openid", "profile", "read:orders"}
	seedApp(t, store, app)

	// 1. Omitting scope defaults to the application's configured Scopes.
	state, err := authorize(t, engine, idp.AuthorizationRequest{
		ServerBaseURL:       "https://acme.example.test",
		OrganizationID:      "acme",
		ClientID:            "spa-client",
		RedirectURI:         "https://spa.example.test/callback",
		CodeChallenge:       crypto.S256Challenge(verifier),
		CodeChallengeMethod: "S256",
	})
	if err != nil {
		t.Fatalf("authorize with default app scopes failed: %v", err)
	}
	redirect, err := engine.CompleteUpstreamAuthentication(context.Background(), state, &models.AuthClaims{
		Subject: "mock_u1",
		Email:   "u1@acme.test",
	})
	if err != nil {
		t.Fatalf("complete auth: %v", err)
	}
	code := strings.Split(strings.Split(redirect, "code=")[1], "&")[0]
	tok, err := engine.ExchangeCodeForToken(context.Background(), idp.TokenRequest{
		GrantType:      idp.GrantAuthorizationCode,
		OrganizationID: "acme",
		ClientID:       "spa-client",
		Code:           code,
		RedirectURI:    "https://spa.example.test/callback",
		CodeVerifier:   verifier,
	})
	if err != nil {
		t.Fatalf("token exchange: %v", err)
	}
	if tok.Scope != "openid profile read:orders" {
		t.Fatalf("expected default app scopes %q, got %q", "openid profile read:orders", tok.Scope)
	}

	// 2. Requesting a permitted subset succeeds.
	if _, err := authorize(t, engine, idp.AuthorizationRequest{
		ServerBaseURL:       "https://acme.example.test",
		OrganizationID:      "acme",
		ClientID:            "spa-client",
		RedirectURI:         "https://spa.example.test/callback",
		Scope:               "openid read:orders",
		CodeChallenge:       crypto.S256Challenge(verifier),
		CodeChallengeMethod: "S256",
	}); err != nil {
		t.Fatalf("expected subset of app scopes to succeed, got: %v", err)
	}

	// 3. Requesting an unpermitted scope fails closed with ErrInvalidScope.
	_, err = engine.PrepareAuthorization(context.Background(), idp.AuthorizationRequest{
		ServerBaseURL:       "https://acme.example.test",
		OrganizationID:      "acme",
		ClientID:            "spa-client",
		RedirectURI:         "https://spa.example.test/callback",
		Scope:               "openid admin:all",
		CodeChallenge:       crypto.S256Challenge(verifier),
		CodeChallengeMethod: "S256",
	})
	if !errors.Is(err, models.ErrInvalidScope) {
		t.Fatalf("expected ErrInvalidScope, got: %v", err)
	}
}

func TestAccessPolicyUsersGroupsTeamsAndClaims(t *testing.T) {
	ctx := context.Background()

	t.Run("allowed_users matches email case-insensitively or namespaced subject", func(t *testing.T) {
		engine, store := newEngine(t)
		app := publicApp()
		app.AccessPolicy = &models.AccessPolicy{
			AllowedUsers: []string{"Alice@Acme.Test", "mock_bob"},
		}
		seedApp(t, store, app)

		login := func(sub, email string) error {
			state, err := authorize(t, engine, idp.AuthorizationRequest{
				ServerBaseURL:       "https://acme.example.test",
				OrganizationID:      "acme",
				ClientID:            "spa-client",
				RedirectURI:         "https://spa.example.test/callback",
				CodeChallenge:       crypto.S256Challenge(verifier),
				CodeChallengeMethod: "S256",
			})
			if err != nil {
				t.Fatalf("authorize: %v", err)
			}
			_, err = engine.CompleteUpstreamAuthentication(ctx, state, &models.AuthClaims{
				Subject: sub,
				Email:   email,
			})
			return err
		}

		if err := login("mock_1", "alice@acme.test"); err != nil {
			t.Fatalf("expected allowed email to succeed: %v", err)
		}
		if err := login("mock_bob", "other@acme.test"); err != nil {
			t.Fatalf("expected allowed subject to succeed: %v", err)
		}
		if err := login("mock_eve", "eve@acme.test"); !errors.Is(err, models.ErrAccessDenied) {
			t.Fatalf("expected unlisted user to fail with ErrAccessDenied, got: %v", err)
		}
	})

	t.Run("allowed_teams checks active AdminUser teams and revokes on refresh", func(t *testing.T) {
		engine, store := newEngine(t)
		app := publicApp()
		app.AccessPolicy = &models.AccessPolicy{
			Enabled:      boolPtr(true),
			AllowedTeams: []string{"team_platform"},
		}
		seedApp(t, store, app)

		adminUser := &models.AdminUser{
			ID:             "usr_alice",
			OrganizationID: "acme",
			Email:          "alice@acme.test",
			Name:           "Alice",
			TeamIDs:        []string{"team_platform"},
			Active:         true,
		}
		uBytes, _ := json.Marshal(adminUser)
		if _, err := store.Put(ctx, storage.AdminUserKey("acme", adminUser.ID), uBytes, ""); err != nil {
			t.Fatalf("seed user: %v", err)
		}

		state, _ := authorize(t, engine, idp.AuthorizationRequest{
			ServerBaseURL:       "https://acme.example.test",
			OrganizationID:      "acme",
			ClientID:            "spa-client",
			RedirectURI:         "https://spa.example.test/callback",
			CodeChallenge:       crypto.S256Challenge(verifier),
			CodeChallengeMethod: "S256",
		})
		redirect, err := engine.CompleteUpstreamAuthentication(ctx, state, &models.AuthClaims{
			Subject: "mock_alice",
			Email:   "alice@acme.test",
		})
		if err != nil {
			t.Fatalf("expected org team member to be allowed, got: %v", err)
		}
		code := strings.Split(strings.Split(redirect, "code=")[1], "&")[0]
		tok, err := engine.ExchangeCodeForToken(ctx, idp.TokenRequest{
			GrantType:      idp.GrantAuthorizationCode,
			OrganizationID: "acme",
			ClientID:       "spa-client",
			Code:           code,
			RedirectURI:    "https://spa.example.test/callback",
			CodeVerifier:   verifier,
		})
		if err != nil {
			t.Fatalf("token exchange: %v", err)
		}

		keys, _ := engine.SigningKeys(ctx, "acme", "app_spa")
		claims, err := crypto.VerifyJWT(tok.AccessToken, keys)
		if err != nil {
			t.Fatalf("verify access token: %v", err)
		}
		if len(claims.Teams) != 1 || claims.Teams[0] != "team_platform" {
			t.Fatalf("expected teams claim to include team_platform, got %v", claims.Teams)
		}

		// Remove Alice from team_platform: subsequent refresh token rotation must be denied.
		adminUser.TeamIDs = nil
		uBytes, _ = json.Marshal(adminUser)
		if _, err := store.Put(ctx, storage.AdminUserKey("acme", adminUser.ID), uBytes, ""); err != nil {
			t.Fatalf("update user: %v", err)
		}
		if _, err := engine.ExchangeCodeForToken(ctx, idp.TokenRequest{
			GrantType:      idp.GrantRefreshToken,
			OrganizationID: "acme",
			ClientID:       "spa-client",
			RefreshToken:   tok.RefreshToken,
		}); !errors.Is(err, models.ErrAccessDenied) {
			t.Fatalf("expected refresh to fail with ErrAccessDenied after team removal, got: %v", err)
		}
	})

	t.Run("enabled policy with no rules denies everyone", func(t *testing.T) {
		engine, store := newEngine(t)
		app := publicApp()
		app.AccessPolicy = &models.AccessPolicy{
			Enabled: boolPtr(true),
		}
		seedApp(t, store, app)

		state, _ := authorize(t, engine, idp.AuthorizationRequest{
			ServerBaseURL:       "https://acme.example.test",
			OrganizationID:      "acme",
			ClientID:            "spa-client",
			RedirectURI:         "https://spa.example.test/callback",
			CodeChallenge:       crypto.S256Challenge(verifier),
			CodeChallengeMethod: "S256",
		})
		if _, err := engine.CompleteUpstreamAuthentication(ctx, state, &models.AuthClaims{
			Subject: "mock_anyone",
			Email:   "anyone@acme.test",
		}); !errors.Is(err, models.ErrAccessDenied) {
			t.Fatalf("expected empty enabled policy to fail closed, got: %v", err)
		}
	})

	t.Run("disabled policy permits access even with rules present", func(t *testing.T) {
		engine, store := newEngine(t)
		app := publicApp()
		app.AccessPolicy = &models.AccessPolicy{
			Enabled:      boolPtr(false),
			AllowedUsers: []string{"only@acme.test"},
		}
		seedApp(t, store, app)

		state, _ := authorize(t, engine, idp.AuthorizationRequest{
			ServerBaseURL:       "https://acme.example.test",
			OrganizationID:      "acme",
			ClientID:            "spa-client",
			RedirectURI:         "https://spa.example.test/callback",
			CodeChallenge:       crypto.S256Challenge(verifier),
			CodeChallengeMethod: "S256",
		})
		if _, err := engine.CompleteUpstreamAuthentication(ctx, state, &models.AuthClaims{
			Subject: "mock_other",
			Email:   "other@acme.test",
		}); err != nil {
			t.Fatalf("expected disabled policy to permit login, got: %v", err)
		}
	})
}

func TestUpstreamCustomClaimsAndGroupsEndToEnd(t *testing.T) {
	server := upstream(t, map[string]any{
		"sub":            "u-99",
		"email":          "dana@corp.test",
		"email_verified": true,
		"name":           "Dana",
		"groups":         []any{"engineering", "oncall"},
		"teams":          []any{"core-auth"},
		"org": map[string]any{
			"department": "security",
			"clearance":  float64(3),
		},
	}, nil)

	engine, store := newEngineWithStore(t)
	app := seedCustomProvider(t, store, &models.IdentityProvider{
		ID:             "corp-oidc",
		OrganizationID: "acme",
		Name:           "Corp OIDC",
		Type:           "oidc",
		ClientID:       "corp-client",
		ClientSecret:   "corp-secret",
		AuthorizeURL:   server.URL + "/authorize",
		TokenURL:       server.URL + "/token",
		UserInfoURL:    server.URL + "/userinfo",
		Enabled:        true,
		ClaimMapping: models.ClaimMapping{
			Subject:       "sub",
			Email:         "email",
			EmailVerified: "email_verified",
			Name:          "name",
			Groups:        "groups",
			Teams:         "teams",
			Custom: map[string]string{
				"department": "org.department",
				"clearance":  "org.clearance",
			},
		},
	})

	// 1. Require group=engineering AND custom claims department=security, clearance=3
	app.AccessPolicy = &models.AccessPolicy{
		AllowedGroups: []string{"engineering"},
		RequiredClaims: map[string][]string{
			"department": {"security", "platform"},
			"clearance":  {"3"},
		},
	}
	saveApp(t, store, app)

	claims := federatedClaims(t, engine, "corp-oidc")
	if claims.CustomClaims["department"] != "security" {
		t.Fatalf("expected custom claim department=security, got %v", claims.CustomClaims)
	}
	if len(claims.Teams) != 1 || claims.Teams[0] != "core-auth" {
		t.Fatalf("expected upstream teams claim core-auth, got %v", claims.Teams)
	}

	// 2. Require a custom claim value the user lacks -> callback denied.
	app.AccessPolicy.RequiredClaims["department"] = []string{"finance"}
	saveApp(t, store, app)

	if _, err := runCallback(t, engine, "corp-oidc"); !errors.Is(err, models.ErrAccessDenied) {
		t.Fatalf("expected mismatched custom claim to fail with ErrAccessDenied, got: %v", err)
	}

	// 3. Switch match_mode to "any": group "engineering" matches even though department=finance does not.
	app.AccessPolicy.MatchMode = models.AccessPolicyMatchAny
	saveApp(t, store, app)

	if _, err := runCallback(t, engine, "corp-oidc"); err != nil {
		t.Fatalf("expected match_mode=any to permit login when group matches, got: %v", err)
	}
}
