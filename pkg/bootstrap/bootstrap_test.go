package bootstrap

import (
	"context"
	"encoding/json"
	"os"
	"sync"
	"testing"

	"github.com/authpole/authpole/pkg/cache"
	"github.com/authpole/authpole/pkg/models"
	"github.com/authpole/authpole/pkg/storage"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/aws-sdk-go-v2/service/ssm/types"
)

type fakeSSMClient struct {
	mu      sync.Mutex
	calls   int
	got     []string
	decrypt bool
	values  map[string]string
}

func (f *fakeSSMClient) GetParameters(_ context.Context, params *ssm.GetParametersInput, _ ...func(*ssm.Options)) (*ssm.GetParametersOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.got = append([]string(nil), params.Names...)
	f.decrypt = aws.ToBool(params.WithDecryption)

	var out []types.Parameter
	for _, name := range params.Names {
		if val, ok := f.values[name]; ok {
			out = append(out, types.Parameter{
				Name:  aws.String(name),
				Value: aws.String(val),
			})
		}
	}
	return &ssm.GetParametersOutput{Parameters: out}, nil
}

func TestLoadOAuthCredentialsWithClient(t *testing.T) {
	t.Setenv("AUTHPOLE_GOOGLE_CLIENT_ID", "already-set")
	t.Setenv("AUTHPOLE_GOOGLE_CLIENT_SECRET", "")
	t.Setenv("AUTHPOLE_GITHUB_CLIENT_ID", "")
	t.Setenv("AUTHPOLE_GITHUB_CLIENT_SECRET", "")

	client := &fakeSSMClient{
		values: map[string]string{
			"/authpole/staging/google_client_secret": "g-secret",
			"/authpole/staging/github_client_id":     "gh-id",
			"/authpole/staging/github_client_secret": "None",
		},
	}

	missing := missingOAuthParams("/authpole/staging")
	if _, exists := missing["/authpole/staging/google_client_id"]; exists {
		t.Fatalf("already-set env var should not be requested from SSM")
	}

	loadOAuthCredentialsWithClient(context.Background(), client, missing)

	if client.calls != 1 {
		t.Fatalf("expected 1 batch SSM call, got %d", client.calls)
	}
	if !client.decrypt {
		t.Fatal("expected WithDecryption=true")
	}
	if got := os.Getenv("AUTHPOLE_GOOGLE_CLIENT_ID"); got != "already-set" {
		t.Fatalf("existing env var overwritten: got %q", got)
	}
	if got := os.Getenv("AUTHPOLE_GOOGLE_CLIENT_SECRET"); got != "g-secret" {
		t.Fatalf("google secret = %q, want g-secret", got)
	}
	if got := os.Getenv("AUTHPOLE_GITHUB_CLIENT_ID"); got != "gh-id" {
		t.Fatalf("github id = %q, want gh-id", got)
	}
	if got := os.Getenv("AUTHPOLE_GITHUB_CLIENT_SECRET"); got != "" {
		t.Fatalf("None sentinel should not be set, got %q", got)
	}
}

func TestSSMPrefixResolution(t *testing.T) {
	t.Setenv("AUTHPOLE_SSM_PREFIX", "")
	t.Setenv("AUTHPOLE_ENVIRONMENT", "")
	if got := SSMPrefix(); got != "/authpole/production" {
		t.Fatalf("default prefix = %q, want /authpole/production", got)
	}

	t.Setenv("AUTHPOLE_ENVIRONMENT", "staging")
	if got := SSMPrefix(); got != "/authpole/staging" {
		t.Fatalf("env prefix = %q, want /authpole/staging", got)
	}

	t.Setenv("AUTHPOLE_SSM_PREFIX", "/custom/prefix/")
	if got := SSMPrefix(); got != "/custom/prefix" {
		t.Fatalf("explicit prefix = %q, want /custom/prefix", got)
	}
}

func TestSeedInitialDataConcurrentAndIdempotent(t *testing.T) {
	store, err := storage.NewMemoryStorage()
	if err != nil {
		t.Fatalf("memory storage: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			SeedInitialData(context.Background(), store, cache.NewMemoryCache())
		}()
	}
	wg.Wait()

	ctx := context.Background()
	for _, key := range []string{
		storage.OrganizationKey("default"),
		storage.AppKey("default", "admin_console"),
		storage.AppKey("default", "demo_app"),
		storage.AppKey("default", "swiish"),
	} {
		if _, err := store.Get(ctx, key); err != nil {
			t.Fatalf("expected seeded key %s: %v", key, err)
		}
	}

	rec, err := store.Get(ctx, storage.AppKey("default", "admin_console"))
	if err != nil {
		t.Fatalf("get admin_console: %v", err)
	}
	var adminApp models.Application
	if err := json.Unmarshal(rec.Data, &adminApp); err != nil {
		t.Fatalf("unmarshal admin_console: %v", err)
	}
	if !adminApp.HasAllowedOrigin("https://console.authpole.com") {
		t.Fatalf("admin_console missing console.authpole.com origin: %v", adminApp.AllowedOrigins)
	}
}

func TestSeedInitialDataSkipEnv(t *testing.T) {
	t.Setenv("AUTHPOLE_SKIP_SEED", "true")

	store, err := storage.NewMemoryStorage()
	if err != nil {
		t.Fatalf("memory storage: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	SeedInitialData(context.Background(), store, cache.NewMemoryCache())

	if _, err := store.Get(context.Background(), storage.OrganizationKey("default")); err != storage.ErrNotFound {
		t.Fatalf("expected ErrNotFound when AUTHPOLE_SKIP_SEED=true, got %v", err)
	}
}
