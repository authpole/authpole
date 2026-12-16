# Auth Pole

**Zero-database OIDC federation and SPIFFE workload identity — as a standalone Go binary or an embedded library.**

[Website](https://authpole.com) · [Documentation](https://authpole.com/docs/) · [Go Reference](https://pkg.go.dev/github.com/authpole/authpole) · [OpenAPI 3.1](https://authpole.com/openapi.json) · [llms.txt](https://authpole.com/llms.txt) · [Admin Console](https://console.authpole.com) · [Apache-2.0 License](LICENSE)

Auth Pole sits between your applications, your services, and your customers' upstream identity providers (Google, GitHub, Microsoft Entra, Okta, or any OIDC/OAuth2 IdP). It normalizes upstream profiles into clean, tenant-scoped RS256 JWTs and issues mTLS-proven, 15-minute SPIFFE JWT-SVIDs for machine-to-machine authentication — **without storing passwords or maintaining a shadow user database**.

---

## Why Auth Pole

- **Zero User Database, Zero PII Liability**: Auth Pole never stores user credentials or replicates user directories. Upstream identities are verified over TLS against the provider's profile endpoint, unverified emails are refused, and claims are normalized via declarative `claim_mapping`.
- **Human + Machine Identity in One Trust Plane**: Issue OIDC + S256 PKCE tokens for browsers and short-lived (15-min) SPIFFE JWT-SVIDs (`spiffe://<domain>/ns/<org>/sa/<workload>`) for workloads. Workloads authenticate via real mutual TLS proof-of-possession — never raw PEM headers.
- **Embed in Go or Deploy Stateless on S3**: Import `github.com/authpole/authpole` to mount OIDC + JWKS directly inside your existing Go service using your own storage and `TenantFromHost`, or deploy the single static binary backed by S3 Compare-And-Swap (CAS) optimistic locking.
- **Strict Multi-Tenant Isolation**: Per-tenant OIDC issuers, per-tenant discovery and JWKS endpoints, `token_use=access` vs `token_use=id` separation, mandatory audience verification (`X-Expected-Audience`), and per-application CORS origin enforcement.
- **Sub-Millisecond Verification**: Sharded in-memory key caching (`pkg/cache`) lets services verify tokens via `VerifyAccessToken` or `/.well-known/jwks.json` with zero database reads on the hot path.

---

## Quickstart (60 Seconds)

### 1. Run the Auth Pole Server

```bash
go build -o bin/authpole ./cmd/server
./bin/authpole -port=8080 -data-dir=./data
```

Live protocol endpoints:
- **OIDC Discovery**: `http://localhost:8080/.well-known/openid-configuration`
- **Tenant Discovery**: `http://localhost:8080/organizations/default/.well-known/openid-configuration`
- **JWKS**: `http://localhost:8080/organizations/default/.well-known/jwks.json`
- **SPIFFE SVID Issuance (mTLS)**: `POST http://localhost:8080/api/v1/spiffe/svid`
- **SPIFFE Trust Bundle**: `http://localhost:8080/.well-known/spiffe/bundle?organization=default`
- **Access Path Validation**: `GET http://localhost:8080/api/v1/auth/validate`
- **Admin REST API**: `http://localhost:8080/api/v1/organizations`

### 2. Launch the Product Site & Admin Console

Both frontends are zero-build static web apps under `web/`:

```bash
# Admin Console (Control Plane) -> http://localhost:3000
npx serve web/admin -p 3000

# Product Site -> http://localhost:3001
npx serve web/site -p 3001
```

In local development, open `http://localhost:3000`, expand **Connect with API Host & Admin Token**, set the API host to `http://localhost:8080`, and authenticate with a bearer token (or configure Google/GitHub platform OAuth credentials below).

### 3. Platform Admin OAuth Credentials (Optional)

To sign into the Admin Console via Google or GitHub OAuth:

```bash
export AUTHPOLE_GOOGLE_CLIENT_ID="123456789-abc.apps.googleusercontent.com"
export AUTHPOLE_GOOGLE_CLIENT_SECRET="your_google_client_secret"

export AUTHPOLE_GITHUB_CLIENT_ID="your_github_client_id"
export AUTHPOLE_GITHUB_CLIENT_SECRET="your_github_client_secret"
```

---

## Embed Auth Pole in a Go Service

Mount Auth Pole directly inside a host service that already owns its HTTP router, storage, and hostname tenancy:

```go
import (
    "github.com/authpole/authpole"
    "github.com/authpole/authpole/pkg/storage"
)

provider, err := authpole.New(authpole.Config{
    // Identity config lives in the host's own store, not a second database.
    Storage: hostStorage,

    // Each tenant is its own OIDC issuer matching its discovery & JWKS origin.
    IssuerResolver: authpole.IssuerFromHostPattern("https://%s.example.com"),

    // Derive tenant from hostname; reserved labels never resolve to a tenant.
    TenantResolver: authpole.TenantFromHost("example.com", "app", "admin", "www"),
    RequireTenant:  true,
})
if err != nil {
    return err
}

mux.Handle("/", provider.Handler())
```

Verify bearer access tokens directly in-process on protected handlers:

```go
claims, err := provider.VerifyAccessToken(ctx, orgID, "my-api", bearerToken)
```

`VerifyAccessToken` enforces the tenant issuer, target audience, RS256 signature, expiration, and `token_use=access`.

---

## SPIFFE Machine-to-Machine (mTLS -> JWT-SVID)

### 1. Exchange mTLS Client Certificate for a 15-Minute JWT-SVID

Auth Pole requires real mutual TLS proof-of-possession (either direct `r.TLS.PeerCertificates` or a verified terminating proxy via `AUTHPOLE_TRUST_PROXY_CLIENT_CERT` + `AUTHPOLE_TRUSTED_PROXIES`). Raw certificates in untrusted headers or bodies are refused.

```bash
curl --cert workload.pem --key workload.key \
  -X POST https://authpole.example.com/api/v1/spiffe/svid \
  -H "X-Organization-ID: default" \
  -H "Content-Type: application/json" \
  -d '{
    "workload_id": "payment_service",
    "audience": "spiffe://authpole.local/ns/default",
    "requested_scopes": ["read:transactions", "write:payments"]
  }'
```

**Response**:

```json
{
  "svid": "eyJhbGciOiJSUzI1NiIsImtpZCI6ImFiMTIzIn0...",
  "spiffe_id": "spiffe://authpole.local/ns/default/sa/payment-service",
  "token_type": "Bearer",
  "expires_in": 900,
  "scope": "read:transactions write:payments",
  "organization_id": "default"
}
```

### 2. Authorizing Service Refreshes the SPIFFE Trust Bundle

```bash
curl -s "https://authpole.example.com/.well-known/spiffe/bundle?organization=default"
```

---

## Compare-And-Swap (CAS) Optimistic Locking

Every write to the Admin API carries `X-Expected-Version` (matching the object's S3 ETag/version). Concurrent modifications fail safely with `409 Conflict` (`cas_conflict`), and the Console prompts the operator to reload the latest state before saving.

---

## Serverless Deployment (AWS Lambda + API Gateway + S3)

Because JayDB persists all configuration, signing keys, and single-use OAuth artifacts directly in Amazon S3 with conditional Compare-And-Swap (`If-Match` / `If-None-Match`), Auth Pole runs completely serverless on AWS Lambda (`provided.al2023`, ARM64) behind API Gateway HTTP API (v2) — with **zero database, zero VPC, zero ALB, and zero EC2 instances**:

```bash
# Build the ARM64 Lambda bootstrap zip (bin/authpole-lambda.zip)
make build-lambda

# Upload package to S3 and update the live Lambda function
make deploy-server

# Plan Terraform infrastructure (Lambda + API Gateway HTTP API v2 + S3 + CloudFront + Route53)
make deploy-terraform
```

Environment variables for `cmd/lambda`:
- `S3_BUCKET` *(required)*: S3 bucket for JayDB CAS storage.
- `AUTHPOLE_ISSUER_BASE_URL`: Public issuer base URL (e.g., `https://access.authpole.com`).
- `AUTHPOLE_SSM_PREFIX`: SSM Parameter Store prefix for platform OAuth credentials (default: `/authpole/production`).
- `AUTHPOLE_SKIP_SEED`: Set to `true` to skip initial org/app seed checks on cold start.
- `AUTHPOLE_SKIP_SSM`: Set to `true` to skip SSM Parameter Store lookups on cold start.

---

## Verification & Testing

```bash
# Run Go unit & race tests
go test -v -race ./...

# Verify Console & Product Site JS syntax, DOM ID mappings, and local endpoints
make test-web
```
