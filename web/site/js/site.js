document.addEventListener('DOMContentLoaded', () => {
  // Resolve Console URL cleanly for local development vs production hosting
  const isLocalHost = window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1';
  if (isLocalHost) {
    const consoleUrl = window.location.port === '3001'
      ? `${window.location.protocol}//${window.location.hostname}:3000`
      : '../admin/index.html';
    document.querySelectorAll('.js-console-link').forEach((link) => {
      link.setAttribute('href', consoleUrl);
    });
  }

  // Mobile menu toggle
  const siteHeader = document.getElementById('siteHeader');
  const mobileMenuBtn = document.getElementById('mobileMenuBtn');
  if (mobileMenuBtn && siteHeader) {
    mobileMenuBtn.addEventListener('click', () => {
      const open = siteHeader.classList.toggle('menu-open');
      mobileMenuBtn.setAttribute('aria-expanded', String(open));
    });
    siteHeader.querySelectorAll('.nav-links a').forEach((a) => {
      a.addEventListener('click', () => {
        siteHeader.classList.remove('menu-open');
        mobileMenuBtn.setAttribute('aria-expanded', 'false');
      });
    });
  }

  // Copy install command
  const copyInstallBtn = document.getElementById('copyInstallBtn');
  const installCmdText = document.getElementById('installCmdText');
  if (copyInstallBtn && installCmdText) {
    copyInstallBtn.addEventListener('click', async () => {
      await copyText(installCmdText.textContent.trim(), copyInstallBtn, 'Copy', 'Copied');
    });
  }

  // Interactive Hero Trust Plane Explorer
  const flows = {
    oidc: {
      steps: [
        {
          num: '01 · Authorize',
          title: 'SPA starts PKCE login',
          artifactTitle: 'Tenant-Scoped Authorization Redirect',
          endpoint: 'GET /organizations/acme/oauth/v2/authorize',
          code: `GET /organizations/acme/oauth/v2/authorize?
  client_id=web_portal
  &redirect_uri=https://app.acme.com/callback
  &response_type=code
  &scope=openid+profile+email
  &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM
  &code_challenge_method=S256
  &idp_hint=google`,
          footnote: 'Public SPA clients enforce S256 PKCE automatically. Redirect URIs require exact registration.'
        },
        {
          num: '02 · Federate',
          title: 'Upstream claims mapped',
          artifactTitle: 'Upstream Profile Verification (Zero User DB)',
          endpoint: 'Upstream UserInfo -> ClaimMapping',
          code: `// Fetched over TLS using upstream access_token
{
  "sub": "109283746519283",
  "email": "maya@acme.com",
  "email_verified": true,   // Refused if false
  "name": "Maya Lin"
}

// Mapped -> Auth Pole normalized identity
// sub: "google_109283746519283"
// upstream_subject: "109283746519283"`,
          footnote: 'No password hashes or user tables are written. Unverified upstream emails are rejected before token minting.'
        },
        {
          num: '03 · Mint JWT',
          title: 'Tenant RS256 token',
          artifactTitle: 'Normalized RS256 Access Token Claims',
          endpoint: 'POST /organizations/acme/oauth/v2/token',
          code: `{
  "iss": "https://acme.example.com",
  "sub": "google_109283746519283",
  "upstream_subject": "109283746519283",
  "aud": "api.acme.com",
  "token_use": "access",
  "organization_id": "acme",
  "app_id": "web_portal",
  "email": "maya@acme.com",
  "original_idp": "google",
  "exp": 1796608116
}`,
          footnote: 'Signed with the tenant active RSA key. Verified offline via JWKS or in-memory in under 1 ms.'
        }
      ]
    },
    spiffe: {
      steps: [
        {
          num: '01 · mTLS Handshake',
          title: 'Workload proves key',
          artifactTitle: 'Mutual TLS Proof-of-Possession Request',
          endpoint: 'POST /api/v1/spiffe/svid',
          code: `POST /api/v1/spiffe/svid HTTP/1.1
Host: authpole.example.com
X-Organization-ID: acme
Content-Type: application/json
# Client certificate verified during TLS handshake
# URI SAN: spiffe://acme.local/ns/acme/sa/payment-worker

{
  "workload_id": "payment_worker",
  "audience": "spiffe://acme.local/ns/acme/sa/ledger",
  "requested_scopes": ["read:invoices", "write:charges"]
}`,
          footnote: 'Raw PEM certificates in untrusted headers are refused. Private key possession via mTLS is mandatory.'
        },
        {
          num: '02 · Issue SVID',
          title: '15-min JWT-SVID',
          artifactTitle: 'Short-Lived SPIFFE JWT-SVID Response',
          endpoint: '200 OK · application/json',
          code: `{
  "svid": "eyJhbGciOiJSUzI1NiIsImtpZCI6ImtleV84YTJjIn0...",
  "spiffe_id": "spiffe://acme.local/ns/acme/sa/payment-worker",
  "token_type": "Bearer",
  "expires_in": 900,
  "scope": "read:invoices write:charges",
  "organization_id": "acme"
}`,
          footnote: 'Requested audiences and scopes are intersected against the workload allow-list before signing.'
        },
        {
          num: '03 · Offline Verify',
          title: 'Trust bundle check',
          artifactTitle: 'Authorizing Service Trust Bundle Refresh',
          endpoint: 'GET /.well-known/spiffe/bundle?organization=acme',
          code: `{
  "spiffe_id": "spiffe://acme.local/ns/acme/sa/trust-bundle",
  "organization_id": "acme",
  "domain": "acme.local",
  "keys": {
    "keys": [
      { "kty": "RSA", "use": "sig", "alg": "RS256", "kid": "key_8a2c" }
    ]
  },
  "version": "tb_1796607216"
}`,
          footnote: 'Receiving services cache the trust bundle and validate incoming machine requests completely offline.'
        }
      ]
    },
    embed: {
      steps: [
        {
          num: '01 · Construct',
          title: 'Bind host storage',
          artifactTitle: 'Embed Auth Pole in Your Existing Go Service',
          endpoint: 'github.com/authpole/authpole',
          code: `provider, err := authpole.New(authpole.Config{
    Storage:        hostStorage, // Reuse your own store
    IssuerResolver: authpole.IssuerFromHostPattern("https://%s.example.com"),
    TenantResolver: authpole.TenantFromHost("example.com", "app", "admin"),
    RequireTenant:  true,
})
if err != nil {
    return err
}`,
          footnote: 'Auth Pole never starts its own listener or reads global config when embedded via authpole.New.'
        },
        {
          num: '02 · Mount HTTP',
          title: 'Serve tenant OIDC',
          artifactTitle: 'Mount Discovery, JWKS, OAuth & SPIFFE Routes',
          endpoint: 'mux.Handle("/", provider.Handler())',
          code: `// Host routes tenant subdomains directly to Auth Pole
mux.Handle("/", provider.Handler())

// Automatically resolves tenant from Host header,
// strips caller-supplied ?organization= parameters,
// and serves per-tenant discovery + JWKS.`,
          footnote: 'TenantFromHost prevents cross-tenant parameter tampering and blocks reserved labels like admin.*.'
        },
        {
          num: '03 · Verify In-Proc',
          title: 'Zero network hop',
          artifactTitle: 'Strict In-Process Request Path Validation',
          endpoint: 'provider.VerifyAccessToken(...)',
          code: `claims, err := provider.VerifyAccessToken(
    r.Context(),
    orgID,
    "billing-api", // Required audience
    bearerToken,
)
// Enforces: matching tenant issuer, matching audience,
// valid RS256 signature, unexpired, and token_use == "access".`,
          footnote: 'Reads signing keys from the shared in-memory cache with automatic cold-start storage fallback.'
        }
      ]
    }
  };

  let activeFlow = 'oidc';
  let activeStepIndex = 0;

  const flowStepsContainer = document.getElementById('flowStepsContainer');
  const flowArtifactTitle = document.getElementById('flowArtifactTitle');
  const flowArtifactEndpoint = document.getElementById('flowArtifactEndpoint');
  const flowArtifactCode = document.getElementById('flowArtifactCode');
  const flowFootnoteText = document.getElementById('flowFootnoteText');

  function renderProtocolExplorer() {
    const flow = flows[activeFlow];
    if (!flow || !flowStepsContainer) return;

    flowStepsContainer.innerHTML = flow.steps.map((step, idx) => `
      <button type="button" class="flow-step ${idx === activeStepIndex ? 'active' : ''}" data-step="${idx}">
        <span class="flow-step-num">${step.num}</span>
        <span class="flow-step-title">${step.title}</span>
      </button>
    `).join('');

    flowStepsContainer.querySelectorAll('.flow-step').forEach((btn) => {
      btn.addEventListener('click', () => {
        activeStepIndex = Number(btn.dataset.step);
        renderProtocolExplorer();
      });
    });

    const step = flow.steps[activeStepIndex] || flow.steps[0];
    flowArtifactTitle.textContent = step.artifactTitle;
    flowArtifactEndpoint.textContent = step.endpoint;
    flowArtifactCode.textContent = step.code;
    flowFootnoteText.textContent = step.footnote;
  }

  document.querySelectorAll('.protocol-tab').forEach((tab) => {
    tab.addEventListener('click', () => {
      document.querySelectorAll('.protocol-tab').forEach((t) => {
        t.classList.remove('active');
        t.setAttribute('aria-selected', 'false');
      });
      tab.classList.add('active');
      tab.setAttribute('aria-selected', 'true');
      activeFlow = tab.dataset.flow;
      activeStepIndex = 0;
      renderProtocolExplorer();
    });
  });

  renderProtocolExplorer();

  // Integration Code Workbench
  const snippets = {
    'go-embed': `package main

import (
    "net/http"

    "github.com/authpole/authpole"
    "github.com/authpole/authpole/pkg/storage"
)

func main() {
    store, _ := storage.NewFSStorage("./data")

    provider, err := authpole.New(authpole.Config{
        Storage:        store,
        IssuerResolver: authpole.IssuerFromHostPattern("https://%s.example.com"),
        TenantResolver: authpole.TenantFromHost("example.com", "app", "admin", "www"),
        RequireTenant:  true,
    })
    if err != nil {
        panic(err)
    }

    mux := http.NewServeMux()
    mux.Handle("/", provider.Handler())

    // Inside any protected handler:
    // claims, err := provider.VerifyAccessToken(r.Context(), orgID, "my-api", bearerToken)
    http.ListenAndServe(":8080", mux)
}`,
    standalone: `# 1. Build and start Auth Pole with local storage (or pass -s3-bucket for AWS S3 CAS)
go build -o bin/authpole ./cmd/server
./bin/authpole -port=8080 -data-dir=./data

# 2. Verify live discovery and JWKS endpoints
curl -s http://localhost:8080/.well-known/openid-configuration | jq .
curl -s "http://localhost:8080/.well-known/jwks.json?organization=default" | jq .

# 3. Launch the static Admin Console
npx serve web/admin -p 3000`,
    'verify-node': `// Offline RS256 verification using tenant JWKS (Node.js / Web Crypto / jose)
import { createRemoteJWKSet, jwtVerify } from 'jose';

const issuer = 'https://acme.example.com';
const jwks = createRemoteJWKSet(
  new URL(\`\${issuer}/organizations/acme/.well-known/jwks.json\`)
);

export async function verifyAccessToken(bearerToken) {
  const { payload } = await jwtVerify(bearerToken, jwks, {
    issuer,
    audience: 'billing-api',
  });

  if (payload.token_use !== 'access') {
    throw new Error('Rejected non-access token');
  }

  return payload; // { sub, upstream_subject, email, organization_id, scope }
}`,
    'spiffe-curl': `# 1. Workload presents its mTLS client certificate + private key to mint a 15-min SVID
curl --cert workload.pem --key workload.key \\
  -X POST https://authpole.example.com/api/v1/spiffe/svid \\
  -H "X-Organization-ID: acme" \\
  -H "Content-Type: application/json" \\
  -d '{
    "workload_id": "payment_service",
    "audience": "spiffe://authpole.local/ns/acme",
    "requested_scopes": ["read:transactions", "write:payments"]
  }'

# 2. Receiving service fetches the SPIFFE trust bundle to verify SVIDs offline
curl -s "https://authpole.example.com/.well-known/spiffe/bundle?organization=acme" | jq .`
  };

  let activeSnippet = 'go-embed';
  const workbenchCode = document.getElementById('workbenchCode');
  const copyCodeBtn = document.getElementById('copyCodeBtn');

  function renderCodeSnippet() {
    if (workbenchCode) {
      workbenchCode.textContent = snippets[activeSnippet] || '';
    }
  }

  document.querySelectorAll('.workbench-tab').forEach((tab) => {
    tab.addEventListener('click', () => {
      document.querySelectorAll('.workbench-tab').forEach((t) => {
        t.classList.remove('active');
        t.setAttribute('aria-selected', 'false');
      });
      tab.classList.add('active');
      tab.setAttribute('aria-selected', 'true');
      activeSnippet = tab.dataset.code;
      renderCodeSnippet();
    });
  });

  if (copyCodeBtn) {
    copyCodeBtn.addEventListener('click', async () => {
      await copyText(snippets[activeSnippet] || '', copyCodeBtn, 'Copy snippet', 'Copied');
    });
  }

  renderCodeSnippet();

  async function copyText(text, button, defaultLabel, copiedLabel) {
    try {
      await navigator.clipboard.writeText(text);
    } catch (_) {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    }
    button.textContent = copiedLabel;
    button.classList.add('copied');
    setTimeout(() => {
      button.textContent = defaultLabel;
      button.classList.remove('copied');
    }, 1800);
  }
});
