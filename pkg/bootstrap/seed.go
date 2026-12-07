package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/authpole/authpole/pkg/cache"
	"github.com/authpole/authpole/pkg/crypto"
	"github.com/authpole/authpole/pkg/models"
	"github.com/authpole/authpole/pkg/storage"
)

// SeedInitialData ensures the default organization, system applications, and signing
// keys exist in storage.
//
// All initial creations use storage.MatchAnyVersion (S3 If-None-Match: *) so
// concurrent cold starts in AWS Lambda cannot overwrite each other or mint competing
// records. Set AUTHPOLE_SKIP_SEED=true to bypass these checks in pre-seeded environments.
func SeedInitialData(ctx context.Context, store storage.Storage, c *cache.MemoryCache) {
	if isTruthyEnv("AUTHPOLE_SKIP_SEED") {
		return
	}

	orgKey := storage.OrganizationKey("default")
	_, err := store.Get(ctx, orgKey)
	if errors.Is(err, storage.ErrNotFound) {
		log.Println("Seeding default organization, application, upstream IDP, and signing keys...")

		now := time.Now()

		// 1. Default Organization
		org := &models.Organization{
			ID:        "default",
			Name:      "Default Organization",
			Domain:    "authpole.local",
			CreatedAt: now,
			UpdatedAt: now,
		}
		putCreateOnly(ctx, store, orgKey, org)

		// 2. Default Application
		app := &models.Application{
			ID:             "demo_app",
			OrganizationID: "default",
			Name:           "Demo Client App",
			ClientID:       "demo_app",
			ClientSecret:   "secret_12345",
			RedirectURIs:   []string{"http://localhost:3000/callback", "http://localhost:8080/oauth/v2/mock_login"},
			AllowedIDPs:    []string{"mock_idp"},
			Scopes:         []string{"openid", "profile", "email"},
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		if ver, ok := putCreateOnly(ctx, store, storage.AppKey("default", "demo_app"), app); ok {
			app.Version = ver
			c.SetApp("default", "demo_app", app, 1*time.Hour)
		}

		// 2b. System Admin Console Application
		adminApp := &models.Application{
			ID:             "admin_console",
			OrganizationID: "default",
			Name:           "Authpole Admin Console",
			ClientID:       "admin_console",
			ClientSecret:   "admin_console_secret",
			RedirectURIs: []string{
				"http://localhost:3000",
				"http://localhost:3000/callback.html",
				"http://127.0.0.1:3000",
				"http://127.0.0.1:3000/callback.html",
				"http://localhost:8080/admin/",
				"https://console.authpole.com",
				"https://console.authpole.com/callback.html",
			},
			AllowedOrigins: []string{
				"http://localhost:3000",
				"http://127.0.0.1:3000",
				"http://localhost:8080",
				"https://console.authpole.com",
			},
			AllowedIDPs: []string{"google", "github"},
			Scopes:      []string{"openid", "profile", "email"},
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		if ver, ok := putCreateOnly(ctx, store, storage.AppKey("default", "admin_console"), adminApp); ok {
			adminApp.Version = ver
			c.SetApp("default", "admin_console", adminApp, 1*time.Hour)
		}

		// 3. Upstream IDPs (Google, GitHub)
		idpGoogle := &models.IdentityProvider{
			ID:             "google",
			OrganizationID: "default",
			Name:           "Google Workspace",
			Type:           "oidc",
			ClientID:       "google_oauth_client_id.apps.googleusercontent.com",
			ClientSecret:   "google_oauth_client_secret",
			AuthorizeURL:   "https://accounts.google.com/o/oauth2/v2/auth",
			TokenURL:       "https://oauth2.googleapis.com/token",
			Scopes:         []string{"openid", "profile", "email"},
			Enabled:        true,
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		putCreateOnly(ctx, store, storage.IDPKey("default", "google"), idpGoogle)

		idpGithub := &models.IdentityProvider{
			ID:             "github",
			OrganizationID: "default",
			Name:           "GitHub Enterprise",
			Type:           "oauth2",
			ClientID:       "github_oauth_client_id",
			ClientSecret:   "github_oauth_client_secret",
			AuthorizeURL:   "https://github.com/login/oauth/authorize",
			TokenURL:       "https://github.com/login/oauth/access_token",
			Scopes:         []string{"user:email", "read:user"},
			Enabled:        true,
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		putCreateOnly(ctx, store, storage.IDPKey("default", "github"), idpGithub)

		// 4. Default RSA Key Pair (org-wide so every app in default has an active key immediately)
		if existingKeys, listErr := store.List(ctx, "organizations/default/keys/"); listErr == nil && len(existingKeys) == 0 {
			if keyPair, genErr := crypto.GenerateRSAKeyPair("default", ""); genErr == nil {
				if kVer, ok := putCreateOnly(ctx, store, storage.KeyPairKey("default", keyPair.ID), keyPair); ok {
					keyPair.Version = kVer
					c.SetSigningKeys("default", "", []*models.SigningKey{keyPair}, 1*time.Hour)
				}
			}
		}

		// 5. Default Admin User, Team, and Role
		adminUser := &models.AdminUser{
			ID:             "admin_root",
			OrganizationID: "default",
			Email:          "admin@authpole.io",
			Name:           "System Admin",
			RoleIDs:        []string{"super_admin"},
			TeamIDs:        []string{"core_ops"},
			Active:         true,
			Status:         "active",
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		putCreateOnly(ctx, store, storage.AdminUserKey("default", adminUser.ID), adminUser)

		role := &models.Role{
			ID:             "super_admin",
			OrganizationID: "default",
			Name:           "Super Administrator",
			Description:    "Full access to all Auth Pole organization configurations and settings",
			Permissions:    []string{"organization:read", "organization:write", "app:manage", "idp:manage", "keys:manage"},
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		putCreateOnly(ctx, store, storage.RoleKey("default", role.ID), role)

		team := &models.Team{
			ID:             "core_ops",
			OrganizationID: "default",
			Name:           "Core Operations Team",
			Description:    "Platform operations and auth pole configuration maintainers",
			RoleIDs:        []string{"super_admin"},
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		putCreateOnly(ctx, store, storage.TeamKey("default", team.ID), team)

		// 6. Default SPIFFE Workload Identity
		spiffeWorkload := &models.SPIFFEWorkload{
			ID:               "payment_service",
			OrganizationID:   "default",
			SPIFFEID:         "spiffe://authpole.local/ns/default/sa/payment-service",
			Name:             "Payment Processing Service",
			AllowedScopes:    []string{"read:transactions", "write:payments"},
			AllowedAudiences: []string{"spiffe://authpole.local/ns/default"},
			Active:           true,
			CreatedAt:        now,
			UpdatedAt:        now,
		}
		putCreateOnly(ctx, store, storage.SPIFFEWorkloadKey("default", spiffeWorkload.ID), spiffeWorkload)
	}

	// Run upgrade backfills concurrently to minimize cold-start RTTs on S3.
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		ensureSwiishApp(ctx, store, c)
	}()

	go func() {
		defer wg.Done()
		backfillAdminConsoleApp(ctx, store, c)
	}()

	wg.Wait()
}

func putCreateOnly(ctx context.Context, store storage.Storage, key string, v any) (string, bool) {
	data, err := json.Marshal(v)
	if err != nil {
		return "", false
	}
	ver, err := store.Put(ctx, key, data, storage.MatchAnyVersion)
	if err != nil {
		return "", false
	}
	return ver, true
}

func ensureSwiishApp(ctx context.Context, store storage.Storage, c *cache.MemoryCache) {
	swiishAppKey := storage.AppKey("default", "swiish")
	if _, err := store.Get(ctx, swiishAppKey); !errors.Is(err, storage.ErrNotFound) {
		return
	}

	redirects := []string{
		"https://web.swii.sh/sh/authpole/callback",
		"http://localhost:8080/sh/authpole/callback",
		"http://127.0.0.1:8080/sh/authpole/callback",
	}
	if extra := os.Getenv("AUTHPOLE_SWIISH_REDIRECT_URIS"); extra != "" {
		for _, u := range strings.Split(extra, ",") {
			if u = strings.TrimSpace(u); u != "" {
				redirects = append(redirects, u)
			}
		}
	}
	now := time.Now()
	swiishApp := &models.Application{
		ID:             "swiish",
		OrganizationID: "default",
		Name:           "swiish Portal Gateway",
		ClientID:       "swiish",
		RedirectURIs:   redirects,
		Scopes:         []string{"openid", "profile", "email"},
		Public:         true,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if ver, ok := putCreateOnly(ctx, store, swiishAppKey, swiishApp); ok {
		swiishApp.Version = ver
		c.SetApp("default", "swiish", swiishApp, 1*time.Hour)
	}
}

func backfillAdminConsoleApp(ctx context.Context, store storage.Storage, c *cache.MemoryCache) {
	adminAppKey := storage.AppKey("default", "admin_console")
	rec, err := store.Get(ctx, adminAppKey)
	if err != nil {
		return
	}

	var adminApp models.Application
	if json.Unmarshal(rec.Data, &adminApp) != nil {
		return
	}

	changed := false
	ensureSlice := func(dst *[]string, required []string) {
		existing := make(map[string]bool, len(*dst))
		for _, v := range *dst {
			existing[v] = true
		}
		for _, r := range required {
			if !existing[r] {
				*dst = append(*dst, r)
				changed = true
			}
		}
	}

	ensureSlice(&adminApp.AllowedIDPs, []string{"google", "github"})
	ensureSlice(&adminApp.AllowedOrigins, []string{
		"http://localhost:3000",
		"http://127.0.0.1:3000",
		"http://localhost:8080",
		"https://console.authpole.com",
	})
	ensureSlice(&adminApp.RedirectURIs, []string{
		"http://localhost:3000",
		"http://localhost:3000/callback.html",
		"http://127.0.0.1:3000",
		"http://127.0.0.1:3000/callback.html",
		"https://console.authpole.com",
		"https://console.authpole.com/callback.html",
	})

	if !changed {
		return
	}

	adminApp.UpdatedAt = time.Now()
	if updated, mErr := json.Marshal(&adminApp); mErr == nil {
		if ver, putErr := store.Put(ctx, adminAppKey, updated, rec.Version); putErr == nil {
			adminApp.Version = ver
			c.SetApp("default", "admin_console", &adminApp, 1*time.Hour)
			log.Printf("Backfilled admin_console application configuration (allowed_idps=%v)", adminApp.AllowedIDPs)
		}
	}
}
