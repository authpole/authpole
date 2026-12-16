# AGENTS.md — Auth Pole Developer & Agent Guide

Auth Pole (`github.com/authpole/authpole`) is a zero-database, multi-tenant Go OIDC federation broker and mTLS-proven SPIFFE JWT-SVID issuer.

## Repository Layout
- `authpole.go` — Embeddable Go library (`authpole.New`, `TenantFromHost`, `IssuerFromHostPattern`, `Provider.Handler`, `Provider.VerifyAccessToken`, `Provider.IssueSVID`)
- `cmd/server/` — Standalone HTTP server binary (`-port`, `-data-dir`, `-s3-bucket`, `-s3-endpoint`)
- `cmd/lambda/` — Serverless AWS Lambda (`provided.al2023`, `arm64`) entrypoint behind API Gateway HTTP API (v2)
- `pkg/api/` — HTTP handlers for OIDC (`/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server`, `/.well-known/jwks.json`, `/oauth/v2/*`), SPIFFE (`/api/v1/spiffe/svid`, `/.well-known/spiffe/bundle`), access validation (`/api/v1/auth/validate`), and CAS-versioned Admin REST APIs (`/api/v1/*`)
- `pkg/idp/` — Federation engine, upstream profile fetching, claim mapping, token signing, SVID issuance
- `pkg/auth/` — Token verification (`TokenValidator.Validate`) with sharded key cache fallback
- `pkg/spiffe/` — Mutual TLS proof-of-possession (`VerifiedClientCert`), certificate fingerprint & URI SAN validation
- `pkg/models/` — `Organization`, `Application`, `IdentityProvider`, `ClaimMapping`, `AccessPolicy`, `TokenProfile`, `SigningKey`, `SPIFFEWorkload`, `AuthClaims`
- `pkg/storage/` — Storage interface (`Get`, `Put`, `Delete`, `List`) backed by JayDB S3 CAS, local filesystem, or memory
- `web/site/` — Product & documentation site deployed to `https://authpole.com` (includes `llms.txt`, `llms-full.txt`, `openapi.json`, `sitemap.xml`, `robots.txt`)
- `web/admin/` — Static Admin Console deployed to `https://console.authpole.com`
- `terraform/` — AWS Lambda, API Gateway v2, S3, CloudFront, ACM, and Route53 IaC

## Security Invariants (Do Not Break)
- Never store user passwords or shadow user PII tables.
- Always enforce `email_verified` checks and fetch upstream user profiles over TLS with the upstream access token.
- Preserve `token_use` (`access` vs `id`) enforcement in `VerifyAccessToken` and `/api/v1/auth/validate`.
- In embedded mode (`Provider.Handler`), `TenantFromHost` strips caller-supplied `?organization=`, `?tenant=`, `X-Organization-ID`, and `X-Tenant-ID`.
- Never trust raw PEM certificates in request bodies or untrusted headers for SPIFFE SVIDs (`spiffe.VerifiedClientCert`).
- Preserve optimistic Compare-And-Swap (`X-Expected-Version` -> `409 Conflict`) on storage writes.

## Verification Commands
```bash
go test -v -race ./...
make test-web
```
