document.addEventListener('DOMContentLoaded', () => {
  const apiHostInput = document.getElementById('apiHostInput');
  const loginApiHostInput = document.getElementById('loginApiHostInput');
  const loginAdminTokenInput = document.getElementById('loginAdminTokenInput');
  const loginTokenBtn = document.getElementById('loginTokenBtn');
  const loginErrorBox = document.getElementById('loginErrorBox');
  const toggleHostEditBtn = document.getElementById('toggleHostEditBtn');
  const hostEditorBox = document.getElementById('hostEditorBox');

  const organizationSelect = document.getElementById('organizationSelect');
  const statusDot = document.getElementById('statusDot');
  const statusText = document.getElementById('statusText');

  const pageBreadcrumb = document.getElementById('pageBreadcrumb');
  const pageTitle = document.getElementById('pageTitle');
  const pageDescription = document.getElementById('pageDescription');
  const refreshBtn = document.getElementById('refreshBtn');
  const createBtn = document.getElementById('createBtn');
  const createBtnLabel = document.getElementById('createBtnLabel');
  const inviteUserBtn = document.getElementById('inviteUserBtn');

  const modalOverlay = document.getElementById('modalOverlay');
  const modalTitle = document.getElementById('modalTitle');
  const modalBody = document.getElementById('modalBody');
  const modalCasBadge = document.getElementById('modalCasBadge');
  const modalCloseBtn = document.getElementById('modalCloseBtn');
  const modalCancelBtn = document.getElementById('modalCancelBtn');
  const modalSaveBtn = document.getElementById('modalSaveBtn');

  const casConflictOverlay = document.getElementById('casConflictOverlay');
  const casConflictRefreshBtn = document.getElementById('casConflictRefreshBtn');

  const loginScreenOverlay = document.getElementById('loginScreenOverlay');
  const loginGoogleBtn = document.getElementById('loginGoogleBtn');
  const loginGithubBtn = document.getElementById('loginGithubBtn');

  const authProfileView = document.getElementById('authProfileView');
  const oidcSignOutBtn = document.getElementById('oidcSignOutBtn');
  const adminUserInitials = document.getElementById('adminUserInitials');
  const adminUserName = document.getElementById('adminUserName');
  const adminUserEmail = document.getElementById('adminUserEmail');

  const mobileSidebarBtn = document.getElementById('mobileSidebarBtn');
  const sidebarBackdrop = document.getElementById('sidebarBackdrop');
  const toastContainer = document.getElementById('toastContainer');

  // Default API host: saved host -> localhost:8080 if local -> production host
  const isLocalHost = window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1';
  const savedHost = localStorage.getItem('authpole_api_host');
  const initialHost = savedHost || (isLocalHost ? 'http://localhost:8080' : 'https://access.authpole.com');
  apiHostInput.value = initialHost;
  if (loginApiHostInput) loginApiHostInput.value = initialHost;

  // Wire Product Site links cleanly for local dev vs deployed
  if (isLocalHost) {
    const siteUrl = window.location.port === '3000'
      ? `${window.location.protocol}//${window.location.hostname}:3001`
      : '../site/index.html';
    document.querySelectorAll('.js-site-link').forEach((el) => el.setAttribute('href', siteUrl));
  }

  let currentTab = 'overview';
  let currentSubTab = 'rbac-users';
  let editingRecord = null;
  let userHasSeenOnboarding = false;

  // In-memory record stores (avoids embedding raw JSON into HTML attributes)
  const recordStore = {
    apps: new Map(),
    idps: new Map(),
    workloads: new Map(),
    users: new Map(),
    teams: new Map(),
    roles: new Map(),
    profiles: new Map()
  };
  // Built-in token profile (server defaults), fetched lazily from /api/v1/token-profiles/_builtin
  let builtinTokenProfile = null;
  let cachedJwksText = '';
  let cachedSpiffeBundleText = '';

  const api = new AuthPoleAPI(
    () => apiHostInput.value,
    () => organizationSelect.value,
    () => localStorage.getItem('authpole_admin_token') || '',
    () => showCASConflictModal(),
    () => handleUnauthorized()
  );

  function escapeHtml(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function showToast(message, type = 'info') {
    if (!toastContainer) return;
    const el = document.createElement('div');
    el.className = `toast ${type === 'error' ? 'toast-error' : type === 'success' ? 'toast-success' : ''}`;
    el.textContent = message;
    toastContainer.appendChild(el);
    setTimeout(() => el.remove(), 3400);
  }

  async function copyToClipboard(text, label = 'Copied to clipboard') {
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
    showToast(label, 'success');
  }

  function decodeJWTPart(b64Url) {
    const base64 = b64Url.replace(/-/g, '+').replace(/_/g, '/');
    const pad = base64.length % 4;
    const padded = pad ? base64 + '='.repeat(4 - pad) : base64;
    return JSON.parse(atob(padded));
  }

  function isJWTExpired(token) {
    if (!token || !token.includes('.')) return false;
    try {
      const parts = token.split('.');
      if (parts.length !== 3) return true;
      const payload = decodeJWTPart(parts[1]);
      if (typeof payload.exp === 'number' && payload.exp * 1000 <= Date.now()) {
        return true;
      }
      return false;
    } catch (_) {
      return true;
    }
  }

  function clearAuthSession() {
    localStorage.removeItem('authpole_admin_token');
    localStorage.removeItem('authpole_id_token');
  }

  function getAuthenticatedUserProfile() {
    const token = localStorage.getItem('authpole_admin_token');
    const idToken = localStorage.getItem('authpole_id_token') || token;
    if (!token) return null;

    if (token === 'authpole_admin_secret_token_123' || !token.includes('.')) {
      return {
        name: 'Local Admin',
        email: 'token-session@local',
        sub: 'static_admin'
      };
    }

    if (isJWTExpired(token)) {
      clearAuthSession();
      return null;
    }

    try {
      const parts = idToken.split('.');
      if (parts.length === 3) {
        const payload = decodeJWTPart(parts[1]);
        if (typeof payload.exp === 'number' && payload.exp * 1000 <= Date.now()) {
          clearAuthSession();
          return null;
        }
        return {
          name: payload.name || payload.preferred_username || payload.sub || 'Admin User',
          email: payload.email || `${payload.sub || 'admin'}@authpole.io`,
          sub: payload.sub || 'admin'
        };
      }
    } catch (_) {
      clearAuthSession();
      return null;
    }

    clearAuthSession();
    return null;
  }

  function computeInitials(name) {
    const parts = String(name || 'AD').trim().split(/\s+/);
    if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
    return String(name || 'AD').slice(0, 2).toUpperCase();
  }

  function requireAuthentication() {
    const profile = getAuthenticatedUserProfile();
    if (!profile) {
      if (authProfileView) authProfileView.classList.add('hidden');
      if (loginScreenOverlay) loginScreenOverlay.classList.remove('hidden');
      return false;
    }

    if (adminUserName) adminUserName.textContent = profile.name;
    if (adminUserEmail) adminUserEmail.textContent = profile.email;
    if (adminUserInitials) adminUserInitials.textContent = computeInitials(profile.name);
    if (authProfileView) authProfileView.classList.remove('hidden');
    if (loginScreenOverlay) loginScreenOverlay.classList.add('hidden');
    return true;
  }

  function handleUnauthorized() {
    const hadToken = Boolean(localStorage.getItem('authpole_admin_token'));
    clearAuthSession();
    if (typeof closeModal === 'function') closeModal();
    if (casConflictOverlay) casConflictOverlay.classList.add('hidden');
    requireAuthentication();
    if (hadToken) {
      showToast('Session expired. Please sign in again.', 'error');
    }
  }

  function triggerOAuthLogin(idpHint = '') {
    const chosenHost = (loginApiHostInput && loginApiHostInput.value.trim()) || apiHostInput.value.trim();
    const apiHost = chosenHost.replace(/\/$/, '');
    apiHostInput.value = apiHost;
    localStorage.setItem('authpole_api_host', apiHost);

    const redirectURI = `${window.location.origin}/callback.html`;
    let authURL = `${apiHost}/oauth/v2/authorize?organization=${encodeURIComponent(organizationSelect.value || 'default')}&client_id=admin_console&redirect_uri=${encodeURIComponent(redirectURI)}&response_type=code&scope=${encodeURIComponent('openid profile email')}`;
    if (idpHint) {
      authURL += `&idp=${encodeURIComponent(idpHint)}&idp_hint=${encodeURIComponent(idpHint)}`;
    }
    window.location.href = authURL;
  }

  if (loginGoogleBtn) loginGoogleBtn.addEventListener('click', () => triggerOAuthLogin('google'));
  if (loginGithubBtn) loginGithubBtn.addEventListener('click', () => triggerOAuthLogin('github'));

  if (loginTokenBtn) {
    loginTokenBtn.addEventListener('click', async () => {
      const host = (loginApiHostInput.value || '').trim().replace(/\/$/, '');
      const token = (loginAdminTokenInput.value || '').trim();
      loginErrorBox.classList.add('hidden');

      if (!host || !token) {
        loginErrorBox.textContent = 'Enter both the Auth Pole API host URL and an admin bearer token.';
        loginErrorBox.classList.remove('hidden');
        return;
      }

      apiHostInput.value = host;
      localStorage.setItem('authpole_api_host', host);
      localStorage.setItem('authpole_admin_token', token);

      try {
        loginTokenBtn.disabled = true;
        loginTokenBtn.textContent = 'Connecting...';
        await api.getOrganizations({ skipUnauthorizedHook: true });
        requireAuthentication();
        showToast('Connected to Auth Pole control plane', 'success');
        await loadOrganizationsDropdownOnly();
        await loadCurrentTabData();
      } catch (err) {
        localStorage.removeItem('authpole_admin_token');
        loginErrorBox.textContent = `Connection failed: ${err.message}`;
        loginErrorBox.classList.remove('hidden');
      } finally {
        loginTokenBtn.disabled = false;
        loginTokenBtn.textContent = 'Connect to Server';
      }
    });
  }

  if (oidcSignOutBtn) {
    oidcSignOutBtn.addEventListener('click', () => {
      localStorage.removeItem('authpole_admin_token');
      localStorage.removeItem('authpole_id_token');
      requireAuthentication();
      showToast('Signed out');
    });
  }

  if (toggleHostEditBtn && hostEditorBox) {
    toggleHostEditBtn.addEventListener('click', () => {
      hostEditorBox.classList.toggle('hidden');
    });
  }

  // Mobile sidebar drawer
  function closeMobileSidebar() {
    document.body.classList.remove('sidebar-open');
  }
  if (mobileSidebarBtn) {
    mobileSidebarBtn.addEventListener('click', () => document.body.classList.toggle('sidebar-open'));
  }
  if (sidebarBackdrop) {
    sidebarBackdrop.addEventListener('click', closeMobileSidebar);
  }

  const tabInfo = {
    overview: {
      title: 'Overview',
      desc: 'Tenant protocol endpoints, federation readiness, and trust plane health.',
      createLabel: 'New Organization'
    },
    organizations: {
      title: 'Organizations',
      desc: 'Multi-tenant isolation units, primary domains, and super-admin bootstrap.',
      createLabel: 'New Organization'
    },
    apps: {
      title: 'Applications',
      desc: 'Registered OIDC relying parties, PKCE settings, CORS origins, and audiences.',
      createLabel: 'New Application'
    },
    idps: {
      title: 'Upstream Identity Providers',
      desc: 'Federated OIDC and OAuth2 providers with built-in presets and custom claim mappings.',
      createLabel: 'Add Upstream IdP'
    },
    profiles: {
      title: 'Token Profiles',
      desc: 'Reusable access, ID and refresh token lifetimes. Attach a profile to an application to apply it.',
      createLabel: 'New Token Profile'
    },
    keys: {
      title: 'Signing Keys & JWKS',
      desc: 'Per-tenant RSA signing keys and public JWKS distribution for offline validation.',
      createLabel: ''
    },
    workloads: {
      title: 'SPIFFE Workloads',
      desc: 'Machine identities bound by mTLS SHA-256 certificate fingerprints and audience allow-lists.',
      createLabel: 'Register Workload'
    },
    rbac: {
      title: 'Users, Teams & Roles',
      desc: 'Console administration access control, user invitations, and role permissions.',
      createLabel: 'New User'
    },
    simulator: {
      title: 'Auth & Token Lab',
      desc: 'Test OIDC authorization flows and verify tokens against the zero-latency access path.',
      createLabel: ''
    }
  };

  function updateCreateButtonLabel() {
    if (currentTab === 'keys' || currentTab === 'simulator') {
      createBtn.style.display = 'none';
      return;
    }
    createBtn.style.display = 'inline-flex';
    if (currentTab === 'rbac') {
      const map = {
        'rbac-users': 'New Admin User',
        'rbac-teams': 'New Team',
        'rbac-roles': 'New Role'
      };
      createBtnLabel.textContent = map[currentSubTab] || 'New Record';
    } else {
      createBtnLabel.textContent = tabInfo[currentTab]?.createLabel || 'New Record';
    }
  }

  function updateBreadcrumb() {
    const org = organizationSelect.value || 'default';
    const label = tabInfo[currentTab]?.title || 'Overview';
    if (pageBreadcrumb) {
      pageBreadcrumb.textContent = `${org} / ${label}`;
    }
  }

  function switchTab(tab) {
    currentTab = tabInfo[tab] ? tab : 'overview';
    document.querySelectorAll('.nav-item').forEach((el) => {
      el.classList.toggle('active', el.dataset.tab === currentTab);
    });
    document.querySelectorAll('.tab-pane').forEach((pane) => pane.classList.remove('active'));
    const pane = document.getElementById(`tab-${currentTab}`) || document.getElementById('tab-overview');
    if (pane) pane.classList.add('active');

    pageTitle.textContent = tabInfo[currentTab].title;
    pageDescription.textContent = tabInfo[currentTab].desc;
    updateBreadcrumb();
    updateCreateButtonLabel();
    closeMobileSidebar();
    loadCurrentTabData();
  }

  // Navigation listeners
  document.querySelectorAll('.nav-item').forEach((item) => {
    item.addEventListener('click', (e) => {
      e.preventDefault();
      switchTab(item.dataset.tab);
    });
  });

  document.querySelectorAll('[data-jump-tab]').forEach((card) => {
    card.addEventListener('click', () => switchTab(card.dataset.jumpTab));
  });

  document.querySelectorAll('.subnav-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.subnav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.subtab-pane').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      currentSubTab = btn.dataset.subtab;
      const pane = document.getElementById(`subtab-${currentSubTab}`);
      if (pane) pane.classList.add('active');
      updateCreateButtonLabel();
      loadCurrentTabData();
    });
  });

  refreshBtn.addEventListener('click', () => {
    loadCurrentTabData();
    showToast('Refreshed control plane data');
  });
  createBtn.addEventListener('click', () => openCreateModal());
  if (inviteUserBtn) inviteUserBtn.addEventListener('click', () => openInviteModal());

  organizationSelect.addEventListener('change', () => {
    if (organizationSelect.value === '__create_new__') {
      organizationSelect.value = organizationSelect.options[0]?.value || 'default';
      openEditModal('organization', null);
      return;
    }
    updateBreadcrumb();
    loadCurrentTabData();
  });

  apiHostInput.addEventListener('change', () => {
    const clean = apiHostInput.value.trim().replace(/\/$/, '');
    apiHostInput.value = clean;
    if (loginApiHostInput) loginApiHostInput.value = clean;
    localStorage.setItem('authpole_api_host', clean);
    checkHealth();
    loadCurrentTabData();
  });

  modalCloseBtn.addEventListener('click', closeModal);
  modalCancelBtn.addEventListener('click', closeModal);
  modalSaveBtn.addEventListener('click', handleSaveRecord);

  modalOverlay.addEventListener('click', (e) => {
    if (e.target === modalOverlay) closeModal();
  });

  casConflictRefreshBtn.addEventListener('click', () => {
    casConflictOverlay.classList.add('hidden');
    closeModal();
    loadCurrentTabData();
  });

  async function checkHealth() {
    try {
      const res = await fetch(`${apiHostInput.value.replace(/\/$/, '')}/healthz`);
      if (res.ok) {
        statusDot.className = 'status-dot online';
        statusText.textContent = 'Connected';
      } else {
        throw new Error();
      }
    } catch (_) {
      statusDot.className = 'status-dot offline';
      statusText.textContent = 'Disconnected';
    }
  }

  async function fetchOrganizationsArray() {
    let orgs = [];
    const userProfile = getAuthenticatedUserProfile();
    if (!userProfile) return [];
    if (userProfile.sub !== 'static_admin') {
      try {
        const { data: uOrgs } = await api.getUserOrganizations();
        orgs = uOrgs || [];
      } catch (err) {
        if (!getAuthenticatedUserProfile()) throw err;
        const { data } = await api.getOrganizations();
        orgs = data || [];
      }
    } else {
      const { data } = await api.getOrganizations();
      orgs = data || [];
    }
    return orgs;
  }

  async function loadOrganizationsDropdownOnly() {
    try {
      const orgs = await fetchOrganizationsArray();
      const currentSelected = organizationSelect.value;
      organizationSelect.innerHTML = '';
      orgs.forEach((o) => {
        const opt = document.createElement('option');
        opt.value = o.id;
        opt.textContent = `${o.id} — ${o.name}`;
        if (o.id === currentSelected) opt.selected = true;
        organizationSelect.appendChild(opt);
      });
      const createOpt = document.createElement('option');
      createOpt.value = '__create_new__';
      createOpt.textContent = '+ Create new organization...';
      organizationSelect.appendChild(createOpt);
      updateBreadcrumb();
      return orgs;
    } catch (err) {
      console.error('Failed to populate organization selector:', err);
      return [];
    }
  }

  async function loadOverview() {
    const orgID = organizationSelect.value || 'default';
    const host = apiHostInput.value.replace(/\/$/, '');

    // Render protocol endpoints immediately
    const endpoints = [
      { name: 'OIDC Discovery', url: `${host}/organizations/${orgID}/.well-known/openid-configuration` },
      { name: 'Organization JWKS', url: `${host}/organizations/${orgID}/.well-known/jwks.json` },
      { name: 'SPIFFE Trust Bundle', url: `${host}/organizations/${orgID}/.well-known/spiffe/bundle` },
      { name: 'Access Path Validate', url: `${host}/api/v1/auth/validate` }
    ];

    const listEl = document.getElementById('overviewEndpointsList');
    if (listEl) {
      listEl.innerHTML = endpoints.map((ep, idx) => `
        <div class="endpoint-row">
          <div class="endpoint-meta">
            <span class="endpoint-name">${escapeHtml(ep.name)}</span>
            <span class="endpoint-url" title="${escapeHtml(ep.url)}">${escapeHtml(ep.url)}</span>
          </div>
          <button type="button" class="btn btn-secondary btn-sm js-copy-ep" data-ep-idx="${idx}">Copy</button>
        </div>
      `).join('');

      listEl.querySelectorAll('.js-copy-ep').forEach((btn) => {
        btn.addEventListener('click', () => {
          const ep = endpoints[Number(btn.dataset.epIdx)];
          if (ep) copyToClipboard(ep.url, `Copied ${ep.name} URL`);
        });
      });
    }

    try {
      const [appsRes, idpsRes, keysRes, workloadsRes] = await Promise.allSettled([
        api.getApps(),
        api.getIDPs(),
        api.getKeys(),
        api.getWorkloads()
      ]);

      const apps = appsRes.status === 'fulfilled' ? (appsRes.value.data || []) : [];
      const idps = idpsRes.status === 'fulfilled' ? (idpsRes.value.data || []) : [];
      const keys = keysRes.status === 'fulfilled' ? (keysRes.value.data || []) : [];
      const workloads = workloadsRes.status === 'fulfilled' ? (workloadsRes.value.data || []) : [];

      const activeKeys = keys.filter((k) => k.active);
      const enabledIdps = idps.filter((i) => i.enabled);
      const pinnedWorkloads = workloads.filter((w) => w.active && w.cert_fingerprint);

      document.getElementById('statAppsCount').textContent = String(apps.length);
      document.getElementById('statIdpsCount').textContent = String(enabledIdps.length);
      document.getElementById('statKeysCount').textContent = String(activeKeys.length);
      document.getElementById('statWorkloadsCount').textContent = String(workloads.length);

      const checklist = [
        {
          done: enabledIdps.length > 0,
          title: 'Upstream Identity Provider configured',
          detail: enabledIdps.length > 0 ? `${enabledIdps.length} active provider(s)` : 'Add Google, GitHub, Microsoft, or custom OIDC',
          tab: 'idps',
          action: 'Configure'
        },
        {
          done: apps.length > 0,
          title: 'Relying Party Application registered',
          detail: apps.length > 0 ? `${apps.length} registered client(s)` : 'Register an OIDC or PKCE SPA client',
          tab: 'apps',
          action: 'Manage'
        },
        {
          done: activeKeys.length > 0,
          title: 'Tenant RSA Signing Key published in JWKS',
          detail: activeKeys.length > 0 ? `${activeKeys.length} active RS256 key(s)` : 'Generate a 2048-bit RSA key pair',
          tab: 'keys',
          action: 'Inspect'
        },
        {
          done: pinnedWorkloads.length > 0,
          title: 'SPIFFE Workload mTLS Fingerprint bound',
          detail: pinnedWorkloads.length > 0
            ? `${pinnedWorkloads.length} workload(s) ready for mTLS SVID issuance`
            : 'Add a SHA-256 cert fingerprint to a workload',
          tab: 'workloads',
          action: 'Configure'
        }
      ];

      const checklistEl = document.getElementById('overviewChecklist');
      if (checklistEl) {
        checklistEl.innerHTML = checklist.map((item, i) => `
          <div class="checklist-row">
            <div class="checklist-info">
              <span class="step-badge ${item.done ? 'done' : ''}">${item.done ? '✓' : i + 1}</span>
              <div>
                <div style="font-weight: 700; font-size: 0.85rem;">${escapeHtml(item.title)}</div>
                <div style="font-size: 0.77rem; color: var(--ink-muted);">${escapeHtml(item.detail)}</div>
              </div>
            </div>
            <button type="button" class="btn btn-secondary btn-sm js-check-jump" data-tab="${item.tab}">${item.action}</button>
          </div>
        `).join('');

        checklistEl.querySelectorAll('.js-check-jump').forEach((btn) => {
          btn.addEventListener('click', () => switchTab(btn.dataset.tab));
        });
      }
    } catch (err) {
      console.error('Failed to load overview metrics:', err);
    }
  }

  async function loadOrganizationsList() {
    try {
      const orgs = await loadOrganizationsDropdownOnly();
      const userProfile = getAuthenticatedUserProfile();
      if (userProfile && orgs.length === 0 && !userHasSeenOnboarding) {
        userHasSeenOnboarding = true;
        openEditModal('organization', null);
      }

      const grid = document.getElementById('organizationsGrid');
      if (!grid) return;

      if (orgs.length === 0) {
        grid.innerHTML = `<div class="empty-state" style="grid-column: 1 / -1;"><strong>No organizations yet</strong>Create your first tenant isolation unit to issue OIDC tokens and SPIFFE SVIDs.</div>`;
        return;
      }

      const activeOrgId = organizationSelect.value;
      grid.innerHTML = orgs.map((o) => `
        <div class="card card-interactive">
          <div class="section-header" style="margin-bottom: 10px;">
            <div>
              <h3>${escapeHtml(o.name)}</h3>
              <p class="subtitle">Domain: <span class="code-inline">${escapeHtml(o.domain || 'Not set')}</span></p>
            </div>
            ${o.id === activeOrgId ? '<span class="card-badge badge-emerald">Active</span>' : ''}
          </div>
          <div style="display: flex; flex-direction: column; gap: 6px; margin-bottom: 16px; font-size: 0.8rem; color: var(--ink-muted);">
            <div>Org ID: <span class="code-inline">${escapeHtml(o.id)}</span></div>
            ${o.version ? `<div>CAS Rev: <span class="code-inline">${escapeHtml(String(o.version).slice(0, 14))}</span></div>` : ''}
          </div>
          <div style="display: flex; gap: 8px;">
            <button type="button" class="btn btn-secondary btn-sm switch-org-btn" data-id="${escapeHtml(o.id)}" style="flex: 1;">Switch</button>
            <button type="button" class="btn btn-secondary btn-sm edit-org-btn" data-id="${escapeHtml(o.id)}" style="flex: 1;">Settings</button>
          </div>
        </div>
      `).join('');

      grid.querySelectorAll('.switch-org-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
          organizationSelect.value = btn.dataset.id;
          updateBreadcrumb();
          showToast(`Switched active organization to ${btn.dataset.id}`, 'success');
          loadCurrentTabData();
        });
      });

      grid.querySelectorAll('.edit-org-btn').forEach((btn) => {
        btn.addEventListener('click', async () => {
          const { data: org } = await api.getOrganization(btn.dataset.id);
          openEditModal('organization', org);
        });
      });
    } catch (err) {
      console.error('Failed to load organizations:', err);
    }
  }

  function isAccessPolicyActive(policy) {
    if (!policy) return false;
    if (typeof policy.enabled === 'boolean') return policy.enabled;
    const hasClaims = policy.required_claims && Object.keys(policy.required_claims).length > 0;
    return Boolean(
      (policy.allowed_users && policy.allowed_users.length) ||
      (policy.allowed_teams && policy.allowed_teams.length) ||
      (policy.allowed_groups && policy.allowed_groups.length) ||
      hasClaims
    );
  }

  function renderAppPolicyBadge(app) {
    const policy = app.access_policy;
    if (!isAccessPolicyActive(policy)) {
      return '<span class="card-badge badge-neutral">All tenant users</span>';
    }
    const parts = [];
    if (policy.allowed_users?.length) parts.push(`${policy.allowed_users.length} user${policy.allowed_users.length === 1 ? '' : 's'}`);
    if (policy.allowed_teams?.length) parts.push(`${policy.allowed_teams.length} team${policy.allowed_teams.length === 1 ? '' : 's'}`);
    if (policy.allowed_groups?.length) parts.push(`${policy.allowed_groups.length} group${policy.allowed_groups.length === 1 ? '' : 's'}`);
    const claimCount = policy.required_claims ? Object.keys(policy.required_claims).length : 0;
    if (claimCount) parts.push(`${claimCount} claim${claimCount === 1 ? '' : 's'}`);
    if (parts.length === 0) {
      return '<span class="card-badge badge-amber" title="Policy enabled with no allow rules: all logins denied">Locked (no rules)</span>';
    }
    return `<span class="card-badge badge-emerald" title="${escapeHtml(parts.join(' · '))}">${escapeHtml(parts.join(' · '))}</span>`;
  }

  async function loadApps() {
    try {
      const [{ data }] = await Promise.all([api.getApps(), refreshTokenProfileStore()]);
      const apps = data || [];
      recordStore.apps.clear();
      apps.forEach((a) => recordStore.apps.set(a.id, a));

      const tbody = document.getElementById('appsTableBody');
      if (apps.length === 0) {
        tbody.innerHTML = `<tr><td colspan="9"><div class="empty-state" style="border:none; padding: 28px;"><strong>No applications registered</strong>Create an OIDC application to enable federated user logins for this organization.</div></td></tr>`;
        return;
      }

      tbody.innerHTML = apps.map((a) => {
        const isPublic = Boolean(a.public || !a.client_secret);
        return `
          <tr>
            <td><strong>${escapeHtml(a.name)}</strong></td>
            <td><span class="code-inline">${escapeHtml(a.client_id)}</span></td>
            <td><span class="card-badge ${isPublic ? 'badge-teal' : 'badge-neutral'}">${isPublic ? 'PKCE Public' : 'Confidential'}</span></td>
            <td>
              <div class="chip-list">
                ${(a.redirect_uris || []).map((u) => `<span class="code-inline">${escapeHtml(u)}</span>`).join('') || '<span style="color: var(--ink-muted);">None</span>'}
              </div>
            </td>
            <td>
              <div class="chip-list">
                ${(a.allowed_idps || []).map((i) => `<span class="card-badge badge-teal">${escapeHtml(i)}</span>`).join('') || '<span class="card-badge badge-neutral">Tenant default</span>'}
              </div>
            </td>
            <td>
              <div class="chip-list">
                ${(a.scopes || []).map((s) => `<span class="code-inline">${escapeHtml(s)}</span>`).join('') || '<span class="card-badge badge-neutral">Any (default)</span>'}
              </div>
            </td>
            <td>${renderAppPolicyBadge(a)}</td>
            <td>${renderAppProfileBadge(a)}</td>
            <td>
              <button type="button" class="btn btn-secondary btn-sm edit-app-btn" data-id="${escapeHtml(a.id)}">Configure</button>
            </td>
          </tr>
        `;
      }).join('');

      tbody.querySelectorAll('.edit-app-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
          const app = recordStore.apps.get(btn.dataset.id);
          if (app) openEditModal('app', app);
        });
      });
    } catch (err) {
      console.error('Failed to load apps:', err);
    }
  }

  // ---------- Token profiles ----------

  // Duration units offered in the profile editor, largest first so
  // pickDurationUnit chooses the most readable one that divides evenly.
  const DURATION_UNITS = [
    { value: 86400, label: 'days' },
    { value: 3600, label: 'hours' },
    { value: 60, label: 'minutes' }
  ];

  function formatDuration(seconds) {
    const s = Number(seconds) || 0;
    if (s <= 0) return '—';
    for (const u of DURATION_UNITS) {
      if (s >= u.value && s % u.value === 0) {
        const n = s / u.value;
        return `${n} ${n === 1 ? u.label.replace(/s$/, '') : u.label}`;
      }
    }
    return s % 60 === 0 ? `${s / 60} min` : `${s} sec`;
  }

  function pickDurationUnit(seconds) {
    const s = Number(seconds) || 0;
    for (const u of DURATION_UNITS) {
      if (s >= u.value && s % u.value === 0) return u.value;
    }
    return 60;
  }

  function durationField(id, label, seconds, hint, allowedUnits = [86400, 3600, 60]) {
    const picked = pickDurationUnit(seconds);
    const unit = !seconds ? allowedUnits[0] : (allowedUnits.includes(picked) ? picked : allowedUnits[allowedUnits.length - 1]);
    const amount = seconds ? Math.round((Number(seconds) / unit) * 100) / 100 : '';
    const options = DURATION_UNITS.filter((u) => allowedUnits.includes(u.value))
      .map((u) => `<option value="${u.value}" ${u.value === unit ? 'selected' : ''}>${u.label}</option>`).join('');
    return `
      <div class="form-group">
        <label for="${id}">${escapeHtml(label)}</label>
        <div class="duration-input">
          <input type="number" id="${id}" min="0" step="any" value="${escapeHtml(String(amount))}" />
          <select id="${id}Unit" aria-label="${escapeHtml(label)} unit">${options}</select>
        </div>
        ${hint ? `<span class="form-hint">${hint}</span>` : ''}
      </div>
    `;
  }

  function readDuration(id) {
    const amount = parseFloat(document.getElementById(id)?.value || '0');
    const unit = parseInt(document.getElementById(`${id}Unit`)?.value || '60', 10);
    if (!Number.isFinite(amount) || amount <= 0) return 0;
    return Math.round(amount * unit);
  }

  async function ensureBuiltinTokenProfile() {
    if (builtinTokenProfile) return builtinTokenProfile;
    try {
      const { data } = await api.getBuiltinTokenProfile();
      builtinTokenProfile = data;
    } catch (_) {
      // Older server without the endpoint: mirror its hardcoded lifetimes.
      builtinTokenProfile = {
        id: '_builtin', name: 'Built-in default',
        access_token_ttl_seconds: 900, id_token_ttl_seconds: 900,
        refresh_token_enabled: true, refresh_token_ttl_seconds: 1209600
      };
    }
    return builtinTokenProfile;
  }

  async function refreshTokenProfileStore() {
    try {
      const [{ data }] = await Promise.all([api.getTokenProfiles(), ensureBuiltinTokenProfile()]);
      recordStore.profiles.clear();
      (data || []).forEach((p) => recordStore.profiles.set(p.id, p));
    } catch (err) {
      console.error('Failed to load token profiles:', err);
    }
  }

  function summarizeProfile(p) {
    if (!p) return '';
    const refresh = p.refresh_token_enabled ? `${formatDuration(p.refresh_token_ttl_seconds)} refresh` : 'no refresh';
    return `${formatDuration(p.access_token_ttl_seconds)} access · ${refresh}`;
  }

  function renderAppProfileBadge(app) {
    if (!app.token_profile_id) {
      const summary = builtinTokenProfile ? summarizeProfile(builtinTokenProfile) : '';
      return `<span class="card-badge badge-neutral" title="${escapeHtml(summary)}">Built-in default</span>`;
    }
    const p = recordStore.profiles.get(app.token_profile_id);
    if (!p) {
      return `<span class="card-badge badge-danger" title="This profile no longer exists; token issuance for this app will fail">Missing: ${escapeHtml(app.token_profile_id)}</span>`;
    }
    return `<span class="card-badge badge-teal" title="${escapeHtml(summarizeProfile(p))}">${escapeHtml(p.name || p.id)}</span>`;
  }

  async function loadTokenProfiles() {
    try {
      const [{ data: apps }] = await Promise.all([api.getApps(), refreshTokenProfileStore()]);
      const appsByProfile = new Map();
      (apps || []).forEach((a) => {
        const key = a.token_profile_id || '';
        if (!appsByProfile.has(key)) appsByProfile.set(key, []);
        appsByProfile.get(key).push(a);
      });

      const renderAppChips = (list) => (list || []).map((a) => `<span class="code-inline">${escapeHtml(a.id)}</span>`).join('')
        || '<span style="color: var(--ink-muted);">None</span>';

      const renderRow = (p, isBuiltin) => `
        <tr>
          <td>
            <strong>${escapeHtml(p.name || p.id)}</strong>
            <div style="font-size: 0.75rem; color: var(--ink-muted);">
              ${isBuiltin ? 'Applied to apps with no profile attached' : `<span class="code-inline">${escapeHtml(p.id)}</span>`}
              ${p.description ? ` · ${escapeHtml(p.description)}` : ''}
            </div>
          </td>
          <td>${escapeHtml(formatDuration(p.access_token_ttl_seconds))}</td>
          <td>${escapeHtml(formatDuration(p.id_token_ttl_seconds))}</td>
          <td>${p.refresh_token_enabled
            ? `<span class="card-badge badge-emerald">Rotating · ${escapeHtml(formatDuration(p.refresh_token_ttl_seconds))} idle</span>`
            : '<span class="card-badge badge-amber">Disabled</span>'}</td>
          <td>${p.refresh_token_enabled
            ? (p.refresh_token_max_lifetime_seconds ? escapeHtml(formatDuration(p.refresh_token_max_lifetime_seconds)) : '<span style="color: var(--ink-muted);">No cap</span>')
            : '<span style="color: var(--ink-muted);">—</span>'}</td>
          <td><div class="chip-list">${renderAppChips(appsByProfile.get(isBuiltin ? '' : p.id))}</div></td>
          <td>
            ${isBuiltin
              ? '<span class="card-badge badge-neutral">Read-only</span>'
              : `<div style="display: flex; gap: 6px;">
                  <button type="button" class="btn btn-secondary btn-sm edit-profile-btn" data-id="${escapeHtml(p.id)}">Configure</button>
                  <button type="button" class="btn btn-danger btn-sm delete-profile-btn" data-id="${escapeHtml(p.id)}">Delete</button>
                </div>`}
          </td>
        </tr>
      `;

      const tbody = document.getElementById('profilesTableBody');
      const profiles = Array.from(recordStore.profiles.values());
      tbody.innerHTML = [
        builtinTokenProfile ? renderRow(builtinTokenProfile, true) : '',
        ...profiles.map((p) => renderRow(p, false))
      ].join('');

      tbody.querySelectorAll('.edit-profile-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
          const p = recordStore.profiles.get(btn.dataset.id);
          if (p) openEditModal('token_profile', p);
        });
      });
      tbody.querySelectorAll('.delete-profile-btn').forEach((btn) => {
        btn.addEventListener('click', async () => {
          const p = recordStore.profiles.get(btn.dataset.id);
          if (!p) return;
          const attached = appsByProfile.get(p.id) || [];
          if (attached.length > 0) {
            showToast(`Detach "${p.name || p.id}" from ${attached.map((a) => a.id).join(', ')} before deleting it.`, 'error');
            return;
          }
          if (!window.confirm(`Delete token profile "${p.name || p.id}"?`)) return;
          try {
            await api.deleteTokenProfile(p.id, p.version);
            showToast(`Deleted token profile ${p.id}`, 'success');
            loadTokenProfiles();
          } catch (err) {
            if (!err.message || !err.message.includes('cas_conflict')) {
              showToast(`Delete failed: ${err.message}`, 'error');
            }
          }
        });
      });
    } catch (err) {
      console.error('Failed to load token profiles:', err);
    }
  }

  async function loadIDPs() {
    try {
      const { data } = await api.getIDPs();
      const idps = data || [];
      recordStore.idps.clear();
      idps.forEach((i) => recordStore.idps.set(i.id, i));

      const grid = document.getElementById('idpsGrid');
      if (idps.length === 0) {
        grid.innerHTML = `<div class="empty-state" style="grid-column: 1 / -1;"><strong>No upstream identity providers configured</strong>Connect Google, GitHub, Microsoft, Facebook, Instagram, or any custom OIDC/OAuth2 IdP.</div>`;
        return;
      }

      grid.innerHTML = idps.map((i) => `
        <div class="card card-interactive">
          <div class="section-header" style="margin-bottom: 10px;">
            <div>
              <h3>${escapeHtml(i.name)}</h3>
              <p class="subtitle">IDP ID: <span class="code-inline">${escapeHtml(i.id)}</span></p>
            </div>
            <div class="chip-list">
              <span class="card-badge badge-neutral">${escapeHtml((i.type || 'oidc').toUpperCase())}</span>
              <span class="card-badge ${i.enabled ? 'badge-emerald' : 'badge-amber'}">${i.enabled ? 'Enabled' : 'Disabled'}</span>
            </div>
          </div>
          <div style="display: flex; flex-direction: column; gap: 6px; margin-bottom: 16px; font-size: 0.8rem; color: var(--ink-muted);">
            <div>Client ID: <span class="code-inline">${escapeHtml(i.client_id || 'Not set')}</span></div>
            ${i.preset ? `<div>Preset: <span class="code-inline">${escapeHtml(i.preset)}</span></div>` : ''}
            ${i.user_info_url ? `<div>UserInfo: <span class="code-inline">${escapeHtml(i.user_info_url)}</span></div>` : ''}
          </div>
          <button type="button" class="btn btn-secondary btn-sm btn-block edit-idp-btn" data-id="${escapeHtml(i.id)}">Configure Provider</button>
        </div>
      `).join('');

      grid.querySelectorAll('.edit-idp-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
          const idp = recordStore.idps.get(btn.dataset.id);
          if (idp) openEditModal('idp', idp);
        });
      });
    } catch (err) {
      console.error('Failed to load IDPs:', err);
    }
  }

  async function loadKeysAndJWKS() {
    try {
      const { data: jwks } = await api.getJWKS();
      cachedJwksText = typeof jwks === 'string' ? jwks : JSON.stringify(jwks, null, 2);
      document.getElementById('jwksCodeView').textContent = cachedJwksText;

      const { data: keys } = await api.getKeys();
      const keyList = keys || [];
      const tbody = document.getElementById('keysTableBody');

      if (keyList.length === 0) {
        tbody.innerHTML = `<tr><td colspan="5"><div class="empty-state" style="border:none; padding: 24px;"><strong>No signing keys found</strong>Generate an RSA-2048 key pair to begin signing JWTs.</div></td></tr>`;
        return;
      }

      tbody.innerHTML = keyList.map((k) => `
        <tr>
          <td><span class="code-inline">${escapeHtml(k.kid)}</span></td>
          <td><span class="card-badge badge-teal">${escapeHtml(k.algorithm)}</span></td>
          <td>${escapeHtml(k.app_id || 'Organization-wide')}</td>
          <td><span class="card-badge ${k.active ? 'badge-emerald' : 'badge-amber'}">${k.active ? 'Active' : 'Inactive'}</span></td>
          <td style="color: var(--ink-muted); font-size: 0.8rem;">${escapeHtml(new Date(k.created_at).toLocaleString())}</td>
        </tr>
      `).join('');
    } catch (err) {
      console.error('Failed to load keys:', err);
    }
  }

  async function loadWorkloads() {
    try {
      const { data: bundle } = await api.getSPIFFEBundle();
      cachedSpiffeBundleText = typeof bundle === 'string' ? bundle : JSON.stringify(bundle, null, 2);
      document.getElementById('spiffeBundleCodeView').textContent = cachedSpiffeBundleText;

      const { data: workloads } = await api.getWorkloads();
      const list = workloads || [];
      recordStore.workloads.clear();
      list.forEach((w) => recordStore.workloads.set(w.id, w));

      const tbody = document.getElementById('workloadsTableBody');
      if (list.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6"><div class="empty-state" style="border:none; padding: 24px;"><strong>No SPIFFE workloads registered</strong>Register a machine workload and bind its SHA-256 client cert fingerprint for mTLS SVID issuance.</div></td></tr>`;
        return;
      }

      tbody.innerHTML = list.map((w) => `
        <tr>
          <td><strong>${escapeHtml(w.name)}</strong></td>
          <td><span class="code-inline">${escapeHtml(w.spiffe_id)}</span></td>
          <td>
            ${w.cert_fingerprint
              ? `<span class="code-inline" title="${escapeHtml(w.cert_fingerprint)}">${escapeHtml(w.cert_fingerprint.slice(0, 16))}…</span>`
              : '<span class="card-badge badge-amber">Missing Fingerprint</span>'}
          </td>
          <td>
            <div class="chip-list">
              ${(w.allowed_scopes || []).map((s) => `<span class="card-badge badge-teal">${escapeHtml(s)}</span>`).join('') || '<span style="color:var(--ink-muted);">None</span>'}
            </div>
          </td>
          <td><span class="card-badge ${w.active ? 'badge-emerald' : 'badge-amber'}">${w.active ? 'Active' : 'Disabled'}</span></td>
          <td>
            <button type="button" class="btn btn-secondary btn-sm edit-workload-btn" data-id="${escapeHtml(w.id)}">Edit</button>
          </td>
        </tr>
      `).join('');

      tbody.querySelectorAll('.edit-workload-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
          const w = recordStore.workloads.get(btn.dataset.id);
          if (w) openEditModal('workload', w);
        });
      });
    } catch (err) {
      console.error('Failed to load SPIFFE workloads:', err);
    }
  }

  async function loadRBAC() {
    try {
      const { data: users } = await api.getUsers();
      recordStore.users.clear();
      (users || []).forEach((u) => recordStore.users.set(u.id, u));

      document.getElementById('usersTableBody').innerHTML = (users || []).map((u) => {
        let statusBadge = `<span class="card-badge badge-emerald">Active</span>`;
        if (u.status === 'invited') statusBadge = `<span class="card-badge badge-amber">Invited</span>`;
        else if (!u.active) statusBadge = `<span class="card-badge badge-amber">Disabled</span>`;

        return `
          <tr>
            <td><strong>${escapeHtml(u.name)}</strong></td>
            <td>${escapeHtml(u.email)}</td>
            <td><div class="chip-list">${(u.role_ids || []).map((r) => `<span class="card-badge badge-teal">${escapeHtml(r)}</span>`).join('')}</div></td>
            <td><div class="chip-list">${(u.team_ids || []).map((t) => `<span class="card-badge badge-neutral">${escapeHtml(t)}</span>`).join('')}</div></td>
            <td>${statusBadge}</td>
            <td><button type="button" class="btn btn-secondary btn-sm edit-user-btn" data-id="${escapeHtml(u.id)}">Edit</button></td>
          </tr>
        `;
      }).join('') || `<tr><td colspan="6"><div class="empty-state" style="border:none;"><strong>No admin users</strong></div></td></tr>`;

      document.querySelectorAll('.edit-user-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
          const u = recordStore.users.get(btn.dataset.id);
          if (u) openEditModal('user', u);
        });
      });

      const { data: teams } = await api.getTeams();
      recordStore.teams.clear();
      (teams || []).forEach((t) => recordStore.teams.set(t.id, t));

      document.getElementById('teamsGrid').innerHTML = (teams || []).map((t) => `
        <div class="card card-interactive">
          <h3>${escapeHtml(t.name)}</h3>
          <p class="subtitle" style="margin-bottom: 12px;">${escapeHtml(t.description || 'No description')}</p>
          <div class="chip-list" style="margin-bottom: 14px;">
            ${(t.role_ids || []).map((r) => `<span class="card-badge badge-teal">${escapeHtml(r)}</span>`).join('')}
          </div>
          <button type="button" class="btn btn-secondary btn-sm btn-block edit-team-btn" data-id="${escapeHtml(t.id)}">Edit Team</button>
        </div>
      `).join('') || `<div class="empty-state" style="grid-column: 1 / -1;"><strong>No teams created</strong></div>`;

      document.querySelectorAll('.edit-team-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
          const t = recordStore.teams.get(btn.dataset.id);
          if (t) openEditModal('team', t);
        });
      });

      const { data: roles } = await api.getRoles();
      recordStore.roles.clear();
      (roles || []).forEach((r) => recordStore.roles.set(r.id, r));

      document.getElementById('rolesGrid').innerHTML = (roles || []).map((r) => `
        <div class="card card-interactive">
          <h3>${escapeHtml(r.name)}</h3>
          <p class="subtitle" style="margin-bottom: 12px;">${escapeHtml(r.description || 'No description')}</p>
          <div class="chip-list" style="margin-bottom: 14px;">
            ${(r.permissions || []).map((p) => `<span class="code-inline">${escapeHtml(p)}</span>`).join('')}
          </div>
          <button type="button" class="btn btn-secondary btn-sm btn-block edit-role-btn" data-id="${escapeHtml(r.id)}">Edit Role</button>
        </div>
      `).join('') || `<div class="empty-state" style="grid-column: 1 / -1;"><strong>No roles defined</strong></div>`;

      document.querySelectorAll('.edit-role-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
          const r = recordStore.roles.get(btn.dataset.id);
          if (r) openEditModal('role', r);
        });
      });
    } catch (err) {
      console.error('Failed to load RBAC:', err);
    }
  }

  function updateSimPreviewUrl() {
    const clientID = document.getElementById('simClientID').value.trim();
    const redirectURI = document.getElementById('simRedirectURI').value.trim();
    const scope = document.getElementById('simScope').value.trim();
    const orgID = organizationSelect.value || 'default';
    const host = apiHostInput.value.replace(/\/$/, '');
    const url = `${host}/organizations/${encodeURIComponent(orgID)}/oauth/v2/authorize?client_id=${encodeURIComponent(clientID)}&redirect_uri=${encodeURIComponent(redirectURI)}&response_type=code&scope=${encodeURIComponent(scope)}`;
    const preview = document.getElementById('simAuthUrlPreview');
    if (preview) preview.textContent = url;
    return url;
  }

  async function loadSimulator() {
    try {
      const { data: apps } = await api.getApps();
      const appList = apps || [];
      const simSelect = document.getElementById('simAppSelect');
      simSelect.innerHTML = appList.map((a) => `<option value="${escapeHtml(a.client_id)}">${escapeHtml(a.name)} (${escapeHtml(a.client_id)})</option>`).join('');

      const syncSelectedApp = () => {
        const chosen = appList.find((a) => a.client_id === simSelect.value);
        if (chosen) {
          document.getElementById('simClientID').value = chosen.client_id;
          if (chosen.redirect_uris && chosen.redirect_uris.length > 0) {
            document.getElementById('simRedirectURI').value = chosen.redirect_uris[0];
          }
          if (chosen.scopes && chosen.scopes.length > 0) {
            document.getElementById('simScope').value = chosen.scopes.join(' ');
          }
          const audInput = document.getElementById('simExpectedAudience');
          if (audInput) {
            audInput.value = (chosen.audiences && chosen.audiences[0]) || chosen.client_id;
          }
        }
        updateSimPreviewUrl();
      };

      simSelect.onchange = syncSelectedApp;
      document.getElementById('simRedirectURI').oninput = updateSimPreviewUrl;
      document.getElementById('simScope').oninput = updateSimPreviewUrl;
      syncSelectedApp();

      document.getElementById('simStartBtn').onclick = () => {
        window.open(updateSimPreviewUrl(), '_blank', 'noopener');
      };

      document.getElementById('simValidateBtn').onclick = async () => {
        const token = document.getElementById('simTokenInput').value.trim();
        const expectedAudience = document.getElementById('simExpectedAudience').value.trim();
        const appID = document.getElementById('simValidateAppID').value.trim();
        const resultBox = document.getElementById('simValidationResult');
        resultBox.classList.remove('hidden', 'is-valid', 'is-invalid');

        if (!token) {
          resultBox.classList.add('is-invalid');
          resultBox.textContent = 'Paste a Bearer JWT token to validate.';
          return;
        }
        if (!expectedAudience) {
          resultBox.classList.add('is-invalid');
          resultBox.textContent = 'Expected Audience is required (sent as X-Expected-Audience).';
          return;
        }

        let decodedPreview = null;
        try {
          const parts = token.split('.');
          if (parts.length === 3) {
            decodedPreview = {
              header: decodeJWTPart(parts[0]),
              payload: decodeJWTPart(parts[1])
            };
          }
        } catch (_) {}

        try {
          const res = await api.validateToken(token, expectedAudience, appID);
          resultBox.classList.add(res.ok ? 'is-valid' : 'is-invalid');
          resultBox.textContent = JSON.stringify({
            http_status: res.status,
            latency_ms: res.latencyMs,
            access_path_response: res.data,
            ...(decodedPreview ? { decoded_jwt: decodedPreview } : {})
          }, null, 2);
        } catch (err) {
          resultBox.classList.add('is-invalid');
          resultBox.textContent = `Validation request failed: ${err.message}`;
        }
      };
    } catch (err) {
      console.error('Failed to load simulator:', err);
    }
  }

  // Keys & SPIFFE Bundle copy / download / generate buttons
  document.getElementById('copyJwksBtn').addEventListener('click', () => {
    if (cachedJwksText) copyToClipboard(cachedJwksText, 'Copied JWKS JSON');
  });

  document.getElementById('downloadJwksBtn').addEventListener('click', async () => {
    const { data: jwks } = await api.getJWKS();
    const content = typeof jwks === 'string' ? jwks : JSON.stringify(jwks, null, 2);
    const blob = new Blob([content], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `jwks_${organizationSelect.value}.json`;
    a.click();
  });

  document.getElementById('copySpiffeBundleBtn').addEventListener('click', () => {
    if (cachedSpiffeBundleText) copyToClipboard(cachedSpiffeBundleText, 'Copied SPIFFE Trust Bundle JSON');
  });

  document.getElementById('downloadSpiffeBundleBtn').addEventListener('click', async () => {
    const { data: bundle } = await api.getSPIFFEBundle();
    const content = typeof bundle === 'string' ? bundle : JSON.stringify(bundle, null, 2);
    const blob = new Blob([content], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `spiffe_bundle_${organizationSelect.value}.json`;
    a.click();
  });

  document.getElementById('generateKeyBtn').addEventListener('click', async () => {
    try {
      await api.generateKey('');
      showToast('Generated new RSA-2048 signing key pair', 'success');
      loadKeysAndJWKS();
    } catch (err) {
      showToast(`Failed to generate key: ${err.message}`, 'error');
    }
  });

  async function loadCurrentTabData() {
    if (!requireAuthentication()) return;
    checkHealth();
    if (currentTab === 'overview') {
      await loadOrganizationsDropdownOnly();
      await loadOverview();
    } else if (currentTab === 'organizations' || currentTab === 'tenants') {
      await loadOrganizationsList();
    } else if (currentTab === 'apps') {
      await loadApps();
    } else if (currentTab === 'idps') {
      await loadIDPs();
    } else if (currentTab === 'profiles') {
      await loadTokenProfiles();
    } else if (currentTab === 'keys') {
      await loadKeysAndJWKS();
    } else if (currentTab === 'rbac') {
      await loadRBAC();
    } else if (currentTab === 'workloads') {
      await loadWorkloads();
    } else if (currentTab === 'simulator') {
      await loadSimulator();
    }
  }

  // Modals
  async function openInviteModal() {
    editingRecord = { type: 'invite_user', record: null };
    modalTitle.textContent = 'Invite Admin User';
    modalCasBadge.textContent = '';

    const { data: availableRoles } = await api.getRoles();
    const rolesHTML = (availableRoles || []).map((r) => `
      <label class="checkbox-label">
        <input type="checkbox" name="mUserRoles" value="${escapeHtml(r.id)}" />
        <span><strong>${escapeHtml(r.name)}</strong> <span class="code-inline">${escapeHtml(r.id)}</span></span>
      </label>
    `).join('') || '<div style="font-size:0.8rem; color:var(--ink-muted);">No roles available.</div>';

    modalBody.innerHTML = `
      <div class="form-group">
        <label for="mEmail">Email Address *</label>
        <input type="email" id="mEmail" placeholder="engineer@company.com" required />
      </div>
      <div class="form-group">
        <label for="mName">Full Name</label>
        <input type="text" id="mName" placeholder="Jordan Taylor" />
      </div>
      <div class="form-group">
        <label>Assign Roles</label>
        <div class="select-list-box">${rolesHTML}</div>
      </div>
    `;
    modalOverlay.classList.remove('hidden');
  }

  async function openEditModal(type, record) {
    editingRecord = { type, record };
    const typeLabelMap = {
      organization: 'Organization',
      app: 'Application',
      idp: 'Upstream IdP',
      token_profile: 'Token Profile',
      workload: 'SPIFFE Workload',
      user: 'Admin User',
      team: 'Team',
      role: 'Role',
      tenant: 'Organization'
    };
    const typeLabel = typeLabelMap[type] || type;
    modalTitle.textContent = record ? `Edit ${typeLabel}` : `Create ${typeLabel}`;
    modalCasBadge.textContent = record?.version ? `CAS: ${String(record.version).slice(0, 14)}` : 'New record';

    if (type === 'organization' || type === 'tenant') {
      const profile = getAuthenticatedUserProfile();
      const defaultName = (!record && profile) ? profile.name : '';
      const defaultEmail = (!record && profile && profile.sub !== 'static_admin') ? profile.email : '';

      const initialUserFields = !record ? `
        <hr class="divider" />
        <div style="font-weight: 700; font-size: 0.88rem; margin-bottom: 4px;">Initial Super Administrator</div>
        <p class="subtitle" style="margin-bottom: 12px;">Provision an initial administrator record for this organization.</p>
        <div class="form-row-2">
          <div class="form-group">
            <label for="mInitUserName">Admin Name</label>
            <input type="text" id="mInitUserName" value="${escapeHtml(defaultName)}" placeholder="Admin Name" />
          </div>
          <div class="form-group">
            <label for="mInitUserEmail">Admin Email</label>
            <input type="email" id="mInitUserEmail" value="${escapeHtml(defaultEmail)}" placeholder="admin@acme.com" />
          </div>
        </div>
      ` : '';

      modalBody.innerHTML = `
        <div class="form-group">
          <label for="mID">Organization ID</label>
          <input type="text" id="mID" class="mono-input" value="${escapeHtml(record?.id || '')}" ${record ? 'readonly' : ''} placeholder="acme" />
        </div>
        <div class="form-row-2">
          <div class="form-group">
            <label for="mName">Organization Name</label>
            <input type="text" id="mName" value="${escapeHtml(record?.name || '')}" placeholder="Acme Corporation" />
          </div>
          <div class="form-group">
            <label for="mDomain">Primary Domain</label>
            <input type="text" id="mDomain" class="mono-input" value="${escapeHtml(record?.domain || '')}" placeholder="acme.com" />
          </div>
        </div>
        ${initialUserFields}
      `;
    } else if (type === 'app') {
      const isPublic = Boolean(record?.public);
      const [, teamsResp] = await Promise.all([
        refreshTokenProfileStore(),
        api.getTeams().catch(() => ({ data: [] }))
      ]);
      const availableTeams = teamsResp?.data || [];
      const currentProfileID = record?.token_profile_id || '';
      const profileOptions = [
        `<option value="" ${!currentProfileID ? 'selected' : ''}>Built-in default${builtinTokenProfile ? ` (${escapeHtml(summarizeProfile(builtinTokenProfile))})` : ''}</option>`,
        ...Array.from(recordStore.profiles.values()).map((p) =>
          `<option value="${escapeHtml(p.id)}" ${p.id === currentProfileID ? 'selected' : ''}>${escapeHtml(p.name || p.id)} (${escapeHtml(summarizeProfile(p))})</option>`),
        ...(currentProfileID && !recordStore.profiles.has(currentProfileID)
          ? [`<option value="${escapeHtml(currentProfileID)}" selected>Missing profile: ${escapeHtml(currentProfileID)}</option>`]
          : [])
      ].join('');

      const appScopesValue = record ? (record.scopes || []).join(', ') : 'openid, profile, email';
      const policy = record?.access_policy || {};
      const policyEnabled = isAccessPolicyActive(record?.access_policy);
      const policyHasContent = Boolean(
        policyEnabled ||
        policy.allowed_users?.length ||
        policy.allowed_teams?.length ||
        policy.allowed_groups?.length ||
        (policy.required_claims && Object.keys(policy.required_claims).length)
      );
      const assignedTeamIDs = policy.allowed_teams || [];
      const knownTeamIDs = new Set(availableTeams.map((t) => t.id));
      const extraTeams = assignedTeamIDs.filter((id) => !knownTeamIDs.has(id));
      const policyTeamsHTML = availableTeams.map((t) => `
        <label class="checkbox-label">
          <input type="checkbox" name="mPolicyTeams" value="${escapeHtml(t.id)}" ${assignedTeamIDs.includes(t.id) ? 'checked' : ''} />
          <span><strong>${escapeHtml(t.name)}</strong> <span class="code-inline">${escapeHtml(t.id)}</span></span>
        </label>
      `).join('') || '<div style="font-size:0.8rem; color:var(--ink-muted);">No organization teams defined under RBAC &rarr; Teams.</div>';
      const requiredClaimsText = Object.entries(policy.required_claims || {})
        .map(([k, vals]) => `${k} = ${(vals || []).join(', ')}`)
        .join('\n');

      modalBody.innerHTML = `
        <div class="form-row-2">
          <div class="form-group">
            <label for="mID">Client ID</label>
            <input type="text" id="mID" class="mono-input" value="${escapeHtml(record?.id || '')}" ${record ? 'readonly' : ''} placeholder="web_portal" />
          </div>
          <div class="form-group">
            <label for="mName">Application Name</label>
            <input type="text" id="mName" value="${escapeHtml(record?.name || '')}" placeholder="Web Portal" />
          </div>
        </div>
        <div class="toggle-row">
          <div>
            <div style="font-weight: 700; font-size: 0.83rem;">Public PKCE Client (SPA / Mobile)</div>
            <div style="font-size: 0.75rem; color: var(--ink-muted);">Requires S256 PKCE instead of a client secret</div>
          </div>
          <input type="checkbox" id="mPublic" ${isPublic ? 'checked' : ''} />
        </div>
        <div class="form-group">
          <label for="mSecret">Client Secret (leave blank for PKCE public clients)</label>
          <input type="text" id="mSecret" class="mono-input" value="${escapeHtml(record?.client_secret || '')}" placeholder="Optional for public PKCE clients" />
        </div>
        <div class="form-group">
          <label for="mRedirects">Exact Redirect URIs (comma separated)</label>
          <input type="text" id="mRedirects" class="mono-input" value="${escapeHtml((record?.redirect_uris || []).join(', '))}" placeholder="https://app.acme.com/callback" />
        </div>
        <div class="form-row-2">
          <div class="form-group">
            <label for="mAllowedOrigins">CORS Allowed Origins</label>
            <input type="text" id="mAllowedOrigins" class="mono-input" value="${escapeHtml((record?.allowed_origins || []).join(', '))}" placeholder="https://app.acme.com" />
          </div>
          <div class="form-group">
            <label for="mAudiences">Token Audiences</label>
            <input type="text" id="mAudiences" class="mono-input" value="${escapeHtml((record?.audiences || []).join(', '))}" placeholder="api.acme.com" />
          </div>
        </div>
        <div class="form-row-2">
          <div class="form-group">
            <label for="mAllowedIdps">Allowed Upstream IdP IDs (comma separated)</label>
            <input type="text" id="mAllowedIdps" class="mono-input" value="${escapeHtml((record?.allowed_idps || []).join(', '))}" placeholder="google, github" />
          </div>
          <div class="form-group">
            <label for="mAppScopes">Application OIDC Scopes (comma or space separated)</label>
            <input type="text" id="mAppScopes" class="mono-input" value="${escapeHtml(appScopesValue)}" placeholder="openid, profile, email, read:orders" />
            <span class="form-hint">Enforced at <span class="code-inline">/oauth/v2/authorize</span>. Leave blank to allow any requested scope.</span>
          </div>
        </div>
        <div class="form-group">
          <label for="mTokenProfile">Token Profile</label>
          <select id="mTokenProfile">${profileOptions}</select>
          <span class="form-hint">Controls access/ID token lifetimes and refresh-token policy. Manage profiles under <strong>Token Profiles</strong>.</span>
        </div>
        <details class="advanced-panel" ${policyHasContent ? 'open' : ''}>
          <summary>Access Control Policy (Users, Teams, Groups &amp; Custom Claims)</summary>
          <div class="toggle-row" style="margin-top: 8px;">
            <div>
              <div style="font-weight: 700; font-size: 0.83rem;">Restrict Application Access</div>
              <div style="font-size: 0.75rem; color: var(--ink-muted);">When enabled, only users matching the rules below can log in or refresh tokens for this app.</div>
            </div>
            <input type="checkbox" id="mPolicyEnabled" ${policyEnabled ? 'checked' : ''} />
          </div>
          <div id="mPolicyFields">
            <div class="form-group">
              <label for="mPolicyMatchMode">Rule Evaluation Mode</label>
              <select id="mPolicyMatchMode">
                <option value="all" ${(policy.match_mode || 'all') !== 'any' ? 'selected' : ''}>Identity allow-lists AND required claims must both match (Default)</option>
                <option value="any" ${policy.match_mode === 'any' ? 'selected' : ''}>Identity allow-lists OR required claims match</option>
              </select>
            </div>
            <div class="form-row-2">
              <div class="form-group">
                <label for="mPolicyUsers">Allowed Users (emails or subjects, comma separated)</label>
                <input type="text" id="mPolicyUsers" class="mono-input" value="${escapeHtml((policy.allowed_users || []).join(', '))}" placeholder="alice@acme.com, google_109283" />
              </div>
              <div class="form-group">
                <label for="mPolicyGroups">Allowed Upstream Groups (comma separated)</label>
                <input type="text" id="mPolicyGroups" class="mono-input" value="${escapeHtml((policy.allowed_groups || []).join(', '))}" placeholder="engineering, security-admins" />
              </div>
            </div>
            <div class="form-group">
              <label>Allowed Organization Teams</label>
              <div class="select-list-box">${policyTeamsHTML}</div>
            </div>
            <div class="form-group">
              <label for="mPolicyExtraTeams">Additional Upstream Team IDs / Names (comma separated)</label>
              <input type="text" id="mPolicyExtraTeams" class="mono-input" value="${escapeHtml(extraTeams.join(', '))}" placeholder="platform-team, sre" />
            </div>
            <div class="form-group" style="margin-bottom: 0;">
              <label for="mPolicyClaims">Required Claims (one <span class="code-inline">claim = val1, val2</span> per line)</label>
              <textarea id="mPolicyClaims" rows="3" placeholder="department = engineering, security&#10;roles = admin">${escapeHtml(requiredClaimsText)}</textarea>
              <span class="form-hint">Matches custom claims mapped on the IdP (<span class="code-inline">custom_claims</span>) or normalized claims (<span class="code-inline">roles</span>, <span class="code-inline">groups</span>, <span class="code-inline">teams</span>, <span class="code-inline">email</span>, <span class="code-inline">original_idp</span>).</span>
            </div>
          </div>
        </details>
      `;
      const syncPolicyFields = () => {
        const on = document.getElementById('mPolicyEnabled').checked;
        document.querySelectorAll('#mPolicyFields input, #mPolicyFields select, #mPolicyFields textarea').forEach((el) => { el.disabled = !on; });
        document.getElementById('mPolicyFields').style.opacity = on ? '1' : '0.5';
      };
      document.getElementById('mPolicyEnabled').addEventListener('change', syncPolicyFields);
      syncPolicyFields();
    } else if (type === 'token_profile') {
      const isNew = !record;
      const base = record || (await ensureBuiltinTokenProfile()) || {};
      const refreshOn = isNew ? true : Boolean(record.refresh_token_enabled);
      modalBody.innerHTML = `
        <div class="form-row-2">
          <div class="form-group">
            <label for="mID">Profile ID</label>
            <input type="text" id="mID" class="mono-input" value="${escapeHtml(record?.id || '')}" ${record ? 'readonly' : ''} placeholder="long_lived_mobile" />
          </div>
          <div class="form-group">
            <label for="mName">Profile Name</label>
            <input type="text" id="mName" value="${escapeHtml(record?.name || '')}" placeholder="Long-lived mobile sessions" />
          </div>
        </div>
        <div class="form-group">
          <label for="mDescription">Description</label>
          <input type="text" id="mDescription" value="${escapeHtml(record?.description || '')}" placeholder="Optional" />
        </div>
        <div class="form-row-2">
          ${durationField('mAccessTTL', 'Access Token Lifetime', base.access_token_ttl_seconds, 'Bearer tokens cannot be revoked before they expire. 1 min – 24 h.', [3600, 60])}
          ${durationField('mIdTTL', 'ID Token Lifetime', base.id_token_ttl_seconds, '1 min – 24 h.', [3600, 60])}
        </div>
        <hr class="divider" />
        <div class="toggle-row">
          <div>
            <div style="font-weight: 700; font-size: 0.83rem;">Issue Refresh Tokens</div>
            <div style="font-size: 0.75rem; color: var(--ink-muted);">Rotating, single-use, server-side. Turning this off also stops existing refresh tokens from working.</div>
          </div>
          <input type="checkbox" id="mRefreshEnabled" ${refreshOn ? 'checked' : ''} />
        </div>
        <div class="form-row-2" id="mRefreshFields">
          ${durationField('mRefreshTTL', 'Refresh Token Idle Lifetime', base.refresh_token_ttl_seconds, 'Sign-in is required if the app does not refresh within this window. 5 min – 365 days.')}
          ${durationField('mRefreshMax', 'Maximum Session Lifetime', base.refresh_token_max_lifetime_seconds, 'Absolute cap from the original sign-in, however often it refreshes. Leave empty for no cap.')}
        </div>
      `;
      const syncRefreshFields = () => {
        const on = document.getElementById('mRefreshEnabled').checked;
        document.querySelectorAll('#mRefreshFields input, #mRefreshFields select').forEach((el) => { el.disabled = !on; });
        document.getElementById('mRefreshFields').style.opacity = on ? '1' : '0.5';
      };
      document.getElementById('mRefreshEnabled').addEventListener('change', syncRefreshFields);
      syncRefreshFields();
    } else if (type === 'idp') {
      const isNew = !record;
      const presetVal = record?.preset || (['google', 'github', 'microsoft', 'facebook', 'instagram', 'mock'].includes(record?.id) ? record.id : (record?.type === 'mock' ? 'mock' : 'custom'));
      const cm = record?.claim_mapping || {};
      const customMappingText = Object.entries(cm.custom || {})
        .map(([k, v]) => `${k} = ${v}`)
        .join('\n');
      const hasAdvancedConfig = Boolean(
        presetVal === 'custom' ||
        record?.scopes?.length ||
        cm.groups || cm.roles || cm.teams ||
        (cm.custom && Object.keys(cm.custom).length)
      );
      modalBody.innerHTML = `
        <div class="form-row-2">
          <div class="form-group">
            <label for="mType">Provider Preset</label>
            <select id="mType">
              <option value="google" ${presetVal === 'google' ? 'selected' : ''}>Google (OIDC Preset)</option>
              <option value="github" ${presetVal === 'github' ? 'selected' : ''}>GitHub (OAuth2 Preset)</option>
              <option value="microsoft" ${presetVal === 'microsoft' ? 'selected' : ''}>Microsoft Entra (OIDC Preset)</option>
              <option value="facebook" ${presetVal === 'facebook' ? 'selected' : ''}>Facebook (OAuth2 Preset)</option>
              <option value="instagram" ${presetVal === 'instagram' ? 'selected' : ''}>Instagram (OAuth2 Preset)</option>
              <option value="custom" ${presetVal === 'custom' ? 'selected' : ''}>Custom OIDC / OAuth2</option>
              <option value="mock" ${presetVal === 'mock' ? 'selected' : ''}>Mock (Local Testing)</option>
            </select>
          </div>
          <div class="form-group">
            <label for="mID">IDP ID</label>
            <input type="text" id="mID" class="mono-input" value="${escapeHtml(record?.id || 'google')}" ${!isNew ? 'readonly' : ''} placeholder="google or okta_corp" />
          </div>
        </div>
        <div class="form-group">
          <label for="mName">Display Name</label>
          <input type="text" id="mName" value="${escapeHtml(record?.name || 'Google Workspace')}" placeholder="e.g. Google Workspace" />
        </div>
        <div class="form-row-2">
          <div class="form-group">
            <label for="mClientID">OAuth Client ID</label>
            <input type="text" id="mClientID" class="mono-input" value="${escapeHtml(record?.client_id || '')}" placeholder="Client ID" />
          </div>
          <div class="form-group">
            <label for="mClientSecret">OAuth Client Secret</label>
            <input type="password" id="mClientSecret" class="mono-input" value="${escapeHtml(record?.client_secret || '')}" placeholder="Leave blank to keep existing" />
          </div>
        </div>
        <details class="advanced-panel" ${hasAdvancedConfig ? 'open' : ''}>
          <summary>Upstream Scopes, Endpoints &amp; Claim Mapping</summary>
          <div class="form-group">
            <label for="mIdpScopes">Upstream Scopes Requested from Provider (comma or space separated)</label>
            <input type="text" id="mIdpScopes" class="mono-input" value="${escapeHtml((record?.scopes || []).join(', '))}" placeholder="openid, profile, email, groups" />
            <span class="form-hint">Leave blank to use preset defaults (e.g. <span class="code-inline">openid email profile</span>).</span>
          </div>
          <div class="form-group">
            <label for="mAuthURL">Authorize URL</label>
            <input type="url" id="mAuthURL" class="mono-input" value="${escapeHtml(record?.authorize_url || '')}" placeholder="https://idp.example.com/oauth2/authorize" />
          </div>
          <div class="form-group">
            <label for="mTokenURL">Token URL</label>
            <input type="url" id="mTokenURL" class="mono-input" value="${escapeHtml(record?.token_url || '')}" placeholder="https://idp.example.com/oauth2/token" />
          </div>
          <div class="form-group">
            <label for="mUserInfoURL">UserInfo URL</label>
            <input type="url" id="mUserInfoURL" class="mono-input" value="${escapeHtml(record?.user_info_url || '')}" placeholder="https://idp.example.com/oauth2/userinfo" />
          </div>
          <div class="form-row-2">
            <div class="form-group">
              <label for="mMapSubject">Subject Field</label>
              <input type="text" id="mMapSubject" class="mono-input" value="${escapeHtml(cm.subject || '')}" placeholder="sub or data.id" />
            </div>
            <div class="form-group">
              <label for="mMapEmail">Email Field</label>
              <input type="text" id="mMapEmail" class="mono-input" value="${escapeHtml(cm.email || '')}" placeholder="email" />
            </div>
          </div>
          <div class="form-row-2">
            <div class="form-group">
              <label for="mMapName">Name Field</label>
              <input type="text" id="mMapName" class="mono-input" value="${escapeHtml(cm.name || '')}" placeholder="name" />
            </div>
            <div class="form-group">
              <label for="mMapGroups">Groups Field</label>
              <input type="text" id="mMapGroups" class="mono-input" value="${escapeHtml(cm.groups || '')}" placeholder="groups" />
            </div>
          </div>
          <div class="form-row-2">
            <div class="form-group">
              <label for="mMapRoles">Roles Field</label>
              <input type="text" id="mMapRoles" class="mono-input" value="${escapeHtml(cm.roles || '')}" placeholder="roles" />
            </div>
            <div class="form-group">
              <label for="mMapTeams">Teams Field</label>
              <input type="text" id="mMapTeams" class="mono-input" value="${escapeHtml(cm.teams || '')}" placeholder="teams" />
            </div>
          </div>
          <div class="form-group" style="margin-bottom: 0;">
            <label for="mMapCustom">Custom Claim Mappings (one <span class="code-inline">claim_name = upstream.json.path</span> per line)</label>
            <textarea id="mMapCustom" rows="3" placeholder="department = org.department&#10;tier = plan">${escapeHtml(customMappingText)}</textarea>
            <span class="form-hint">Extracted into <span class="code-inline">custom_claims</span> in Auth Pole JWTs and available in app access policies.</span>
          </div>
        </details>
      `;

      if (isNew) {
        const presetNames = {
          google: ['google', 'Google Workspace'],
          github: ['github', 'GitHub'],
          microsoft: ['microsoft', 'Microsoft Entra ID'],
          facebook: ['facebook', 'Facebook'],
          instagram: ['instagram', 'Instagram'],
          mock: ['mock_idp', 'Mock Developer IdP'],
          custom: ['custom_oidc', 'Custom OIDC Provider']
        };
        document.getElementById('mType').addEventListener('change', (e) => {
          const pair = presetNames[e.target.value];
          if (pair) {
            document.getElementById('mID').value = pair[0];
            document.getElementById('mName').value = pair[1];
          }
        });
      }
    } else if (type === 'workload') {
      const orgID = organizationSelect.value || 'default';
      modalBody.innerHTML = `
        <div class="form-row-2">
          <div class="form-group">
            <label for="mID">Workload ID</label>
            <input type="text" id="mID" class="mono-input" value="${escapeHtml(record?.id || '')}" ${record ? 'readonly' : ''} placeholder="payment_service" />
          </div>
          <div class="form-group">
            <label for="mName">Workload Name</label>
            <input type="text" id="mName" value="${escapeHtml(record?.name || '')}" placeholder="Payment Processing Service" />
          </div>
        </div>
        <div class="form-group">
          <label for="mSPIFFEID">SPIFFE ID URI</label>
          <input type="text" id="mSPIFFEID" class="mono-input" value="${escapeHtml(record?.spiffe_id || '')}" placeholder="spiffe://authpole.local/ns/${escapeHtml(orgID)}/sa/payment-service" />
        </div>
        <div class="form-group">
          <label for="mFingerprint">mTLS Client Cert SHA-256 Fingerprint (required for SVID issuance)</label>
          <input type="text" id="mFingerprint" class="mono-input" value="${escapeHtml(record?.cert_fingerprint || '')}" placeholder="64-character hex SHA-256 digest" />
        </div>
        <div class="form-row-2">
          <div class="form-group">
            <label for="mScopes">Allowed Scopes (comma separated)</label>
            <input type="text" id="mScopes" class="mono-input" value="${escapeHtml((record?.allowed_scopes || []).join(', '))}" placeholder="read:transactions, write:payments" />
          </div>
          <div class="form-group">
            <label for="mWorkloadAudiences">Allowed Audiences (comma separated)</label>
            <input type="text" id="mWorkloadAudiences" class="mono-input" value="${escapeHtml((record?.allowed_audiences || []).join(', '))}" placeholder="spiffe://authpole.local/ns/${escapeHtml(orgID)}" />
          </div>
        </div>
      `;
    } else if (type === 'user') {
      const { data: availableRoles } = await api.getRoles();
      const { data: availableTeams } = await api.getTeams();
      const assignedRoles = record?.role_ids || [];
      const assignedTeams = record?.team_ids || [];

      const rolesHTML = (availableRoles || []).map((r) => `
        <label class="checkbox-label">
          <input type="checkbox" name="mUserRoles" value="${escapeHtml(r.id)}" ${assignedRoles.includes(r.id) ? 'checked' : ''} />
          <span><strong>${escapeHtml(r.name)}</strong> <span class="code-inline">${escapeHtml(r.id)}</span></span>
        </label>
      `).join('') || '<div style="font-size:0.8rem; color:var(--ink-muted);">No roles available.</div>';

      const teamsHTML = (availableTeams || []).map((t) => `
        <label class="checkbox-label">
          <input type="checkbox" name="mUserTeams" value="${escapeHtml(t.id)}" ${assignedTeams.includes(t.id) ? 'checked' : ''} />
          <span><strong>${escapeHtml(t.name)}</strong> <span class="code-inline">${escapeHtml(t.id)}</span></span>
        </label>
      `).join('') || '<div style="font-size:0.8rem; color:var(--ink-muted);">No teams available.</div>';

      modalBody.innerHTML = `
        <div class="form-row-2">
          <div class="form-group">
            <label for="mID">User ID</label>
            <input type="text" id="mID" class="mono-input" value="${escapeHtml(record?.id || '')}" ${record ? 'readonly' : ''} placeholder="usr_12345" />
          </div>
          <div class="form-group">
            <label for="mName">Full Name</label>
            <input type="text" id="mName" value="${escapeHtml(record?.name || '')}" placeholder="Alex Engineer" />
          </div>
        </div>
        <div class="form-group">
          <label for="mEmail">Email Address</label>
          <input type="email" id="mEmail" value="${escapeHtml(record?.email || '')}" placeholder="alex@acme.com" />
        </div>
        <div class="form-group">
          <label>Assigned Roles</label>
          <div class="select-list-box">${rolesHTML}</div>
        </div>
        <div class="form-group">
          <label>Teams</label>
          <div class="select-list-box">${teamsHTML}</div>
        </div>
      `;
    } else if (type === 'team') {
      const { data: availableRoles } = await api.getRoles();
      const assignedRoles = record?.role_ids || [];

      const rolesHTML = (availableRoles || []).map((r) => `
        <label class="checkbox-label">
          <input type="checkbox" name="mTeamRoles" value="${escapeHtml(r.id)}" ${assignedRoles.includes(r.id) ? 'checked' : ''} />
          <span><strong>${escapeHtml(r.name)}</strong> <span class="code-inline">${escapeHtml(r.id)}</span></span>
        </label>
      `).join('') || '<div style="font-size:0.8rem; color:var(--ink-muted);">No roles available.</div>';

      modalBody.innerHTML = `
        <div class="form-row-2">
          <div class="form-group">
            <label for="mID">Team ID</label>
            <input type="text" id="mID" class="mono-input" value="${escapeHtml(record?.id || '')}" ${record ? 'readonly' : ''} placeholder="team_platform" />
          </div>
          <div class="form-group">
            <label for="mName">Team Name</label>
            <input type="text" id="mName" value="${escapeHtml(record?.name || '')}" placeholder="Platform Engineering" />
          </div>
        </div>
        <div class="form-group">
          <label for="mDescription">Description</label>
          <input type="text" id="mDescription" value="${escapeHtml(record?.description || '')}" placeholder="Core identity & infrastructure maintainers" />
        </div>
        <div class="form-group">
          <label>Team Roles</label>
          <div class="select-list-box">${rolesHTML}</div>
        </div>
      `;
    } else if (type === 'role') {
      modalBody.innerHTML = `
        <div class="form-row-2">
          <div class="form-group">
            <label for="mID">Role ID</label>
            <input type="text" id="mID" class="mono-input" value="${escapeHtml(record?.id || '')}" ${record ? 'readonly' : ''} placeholder="role_admin" />
          </div>
          <div class="form-group">
            <label for="mName">Role Name</label>
            <input type="text" id="mName" value="${escapeHtml(record?.name || '')}" placeholder="Super Administrator" />
          </div>
        </div>
        <div class="form-group">
          <label for="mDescription">Description</label>
          <input type="text" id="mDescription" value="${escapeHtml(record?.description || '')}" placeholder="Full control over org resources" />
        </div>
        <div class="form-group">
          <label for="mPermissions">Permissions (comma separated)</label>
          <input type="text" id="mPermissions" class="mono-input" value="${escapeHtml((record?.permissions || []).join(', '))}" placeholder="organization:write, app:manage, idp:manage, keys:manage" />
        </div>
      `;
    }

    modalOverlay.classList.remove('hidden');
  }

  async function openCreateModal() {
    if (currentTab === 'overview' || currentTab === 'organizations' || currentTab === 'tenants') openEditModal('organization', null);
    else if (currentTab === 'apps') openEditModal('app', null);
    else if (currentTab === 'idps') openEditModal('idp', null);
    else if (currentTab === 'profiles') openEditModal('token_profile', null);
    else if (currentTab === 'workloads') openEditModal('workload', null);
    else if (currentTab === 'rbac') {
      if (currentSubTab === 'rbac-users') openEditModal('user', null);
      else if (currentSubTab === 'rbac-teams') openEditModal('team', null);
      else if (currentSubTab === 'rbac-roles') openEditModal('role', null);
    }
  }

  function closeModal() {
    modalOverlay.classList.add('hidden');
    editingRecord = null;
  }

  function showCASConflictModal() {
    casConflictOverlay.classList.remove('hidden');
  }

  function splitCSV(val) {
    return String(val || '').split(',').map((s) => s.trim()).filter(Boolean);
  }

  function splitScopes(val) {
    return Array.from(new Set(String(val || '').split(/[\s,]+/).map((s) => s.trim()).filter(Boolean)));
  }

  function parseRequiredClaimsText(val) {
    const out = {};
    const lines = String(val || '').split('\n');
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line) continue;
      const idx = line.indexOf('=');
      if (idx <= 0) {
        throw new Error(`Invalid required claim rule "${line}". Use "claim = val1, val2".`);
      }
      const key = line.slice(0, idx).trim();
      const vals = splitCSV(line.slice(idx + 1));
      if (vals.length === 0) {
        throw new Error(`Required claim "${key}" must specify at least one allowed value.`);
      }
      out[key] = vals;
    }
    return Object.keys(out).length > 0 ? out : undefined;
  }

  function parseCustomMappingsText(val) {
    const out = {};
    const lines = String(val || '').split('\n');
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line) continue;
      const idx = line.indexOf('=');
      if (idx <= 0) {
        throw new Error(`Invalid custom claim mapping "${line}". Use "claim_name = upstream.path".`);
      }
      const key = line.slice(0, idx).trim();
      const path = line.slice(idx + 1).trim();
      if (!path) {
        throw new Error(`Custom claim mapping "${key}" must specify an upstream JSON path.`);
      }
      out[key] = path;
    }
    return Object.keys(out).length > 0 ? out : undefined;
  }

  async function handleSaveRecord() {
    if (!editingRecord) return;
    const { type, record } = editingRecord;
    const expectedVersion = record ? record.version : '';

    try {
      if (type === 'organization' || type === 'tenant') {
        const orgData = {
          id: document.getElementById('mID').value.trim(),
          name: document.getElementById('mName').value.trim(),
          domain: document.getElementById('mDomain').value.trim(),
          version: expectedVersion
        };
        const initNameElem = document.getElementById('mInitUserName');
        const initEmailElem = document.getElementById('mInitUserEmail');
        if (initEmailElem && initEmailElem.value.trim()) {
          orgData.initial_user = {
            name: initNameElem ? initNameElem.value.trim() : '',
            email: initEmailElem.value.trim()
          };
        }
        await api.saveOrganization(orgData, expectedVersion);
      } else if (type === 'invite_user') {
        const selectedRoles = Array.from(document.querySelectorAll('input[name="mUserRoles"]:checked')).map((cb) => cb.value);
        const email = document.getElementById('mEmail').value.trim();
        const name = document.getElementById('mName').value.trim();
        if (!email) {
          showToast('Email address is required to invite a user.', 'error');
          return;
        }
        await api.inviteUser({ email, name, role_ids: selectedRoles });
      } else if (type === 'app') {
        const policyEnabled = Boolean(document.getElementById('mPolicyEnabled').checked);
        const allowedUsers = splitCSV(document.getElementById('mPolicyUsers').value);
        const checkedTeams = Array.from(document.querySelectorAll('input[name="mPolicyTeams"]:checked')).map((cb) => cb.value);
        const extraTeams = splitCSV(document.getElementById('mPolicyExtraTeams').value);
        const allowedTeams = Array.from(new Set([...checkedTeams, ...extraTeams]));
        const allowedGroups = splitCSV(document.getElementById('mPolicyGroups').value);
        const requiredClaims = parseRequiredClaimsText(document.getElementById('mPolicyClaims').value);
        const matchMode = document.getElementById('mPolicyMatchMode').value;

        const hasPolicyRules = Boolean(
          allowedUsers.length ||
          allowedTeams.length ||
          allowedGroups.length ||
          requiredClaims
        );

        const appData = {
          id: document.getElementById('mID').value.trim(),
          client_id: document.getElementById('mID').value.trim(),
          name: document.getElementById('mName').value.trim(),
          public: Boolean(document.getElementById('mPublic').checked),
          client_secret: document.getElementById('mSecret').value.trim(),
          redirect_uris: splitCSV(document.getElementById('mRedirects').value),
          allowed_origins: splitCSV(document.getElementById('mAllowedOrigins').value),
          audiences: splitCSV(document.getElementById('mAudiences').value),
          allowed_idps: splitCSV(document.getElementById('mAllowedIdps').value),
          token_profile_id: document.getElementById('mTokenProfile').value,
          scopes: splitScopes(document.getElementById('mAppScopes').value),
          version: expectedVersion
        };
        if (policyEnabled || hasPolicyRules) {
          appData.access_policy = {
            enabled: policyEnabled,
            match_mode: matchMode,
            allowed_users: allowedUsers,
            allowed_teams: allowedTeams,
            allowed_groups: allowedGroups,
            required_claims: requiredClaims
          };
        }
        await api.saveApp(appData, expectedVersion);
      } else if (type === 'token_profile') {
        const id = document.getElementById('mID').value.trim();
        if (!id) {
          showToast('Profile ID is required.', 'error');
          return;
        }
        const refreshEnabled = Boolean(document.getElementById('mRefreshEnabled').checked);
        const profileData = {
          id,
          name: document.getElementById('mName').value.trim() || id,
          description: document.getElementById('mDescription').value.trim(),
          access_token_ttl_seconds: readDuration('mAccessTTL'),
          id_token_ttl_seconds: readDuration('mIdTTL'),
          refresh_token_enabled: refreshEnabled,
          refresh_token_ttl_seconds: refreshEnabled ? readDuration('mRefreshTTL') : 0,
          refresh_token_max_lifetime_seconds: refreshEnabled ? readDuration('mRefreshMax') : 0,
          created_at: record?.created_at,
          version: expectedVersion
        };
        await api.saveTokenProfile(profileData, expectedVersion);
      } else if (type === 'idp') {
        const providerSel = document.getElementById('mType').value;
        const providerTypeMap = {
          google: 'oidc',
          microsoft: 'oidc',
          github: 'oauth2',
          facebook: 'oauth2',
          instagram: 'oauth2',
          mock: 'mock',
          custom: 'oidc'
        };
        const customMappings = parseCustomMappingsText(document.getElementById('mMapCustom').value);
        const idpData = {
          id: document.getElementById('mID').value.trim() || providerSel,
          name: document.getElementById('mName').value.trim() || providerSel,
          type: providerTypeMap[providerSel] || 'oidc',
          preset: ['google', 'github', 'microsoft', 'facebook', 'instagram'].includes(providerSel) ? providerSel : '',
          client_id: document.getElementById('mClientID').value.trim(),
          client_secret: document.getElementById('mClientSecret').value.trim(),
          authorize_url: document.getElementById('mAuthURL').value.trim(),
          token_url: document.getElementById('mTokenURL').value.trim(),
          user_info_url: document.getElementById('mUserInfoURL').value.trim(),
          scopes: splitScopes(document.getElementById('mIdpScopes').value),
          claim_mapping: {
            subject: document.getElementById('mMapSubject').value.trim(),
            email: document.getElementById('mMapEmail').value.trim(),
            name: document.getElementById('mMapName').value.trim(),
            groups: document.getElementById('mMapGroups').value.trim(),
            roles: document.getElementById('mMapRoles').value.trim(),
            teams: document.getElementById('mMapTeams').value.trim(),
            custom: customMappings
          },
          enabled: record ? record.enabled : true,
          version: expectedVersion
        };
        if (!idpData.client_secret) delete idpData.client_secret;
        await api.saveIDP(idpData, expectedVersion);
      } else if (type === 'workload') {
        const workloadData = {
          id: document.getElementById('mID').value.trim(),
          name: document.getElementById('mName').value.trim(),
          spiffe_id: document.getElementById('mSPIFFEID').value.trim(),
          cert_fingerprint: document.getElementById('mFingerprint').value.trim(),
          allowed_scopes: splitCSV(document.getElementById('mScopes').value),
          allowed_audiences: splitCSV(document.getElementById('mWorkloadAudiences').value),
          active: true,
          version: expectedVersion
        };
        await api.saveWorkload(workloadData, expectedVersion);
      } else if (type === 'user') {
        const selectedRoles = Array.from(document.querySelectorAll('input[name="mUserRoles"]:checked')).map((cb) => cb.value);
        const selectedTeams = Array.from(document.querySelectorAll('input[name="mUserTeams"]:checked')).map((cb) => cb.value);
        const userData = {
          id: document.getElementById('mID').value.trim(),
          name: document.getElementById('mName').value.trim(),
          email: document.getElementById('mEmail').value.trim(),
          role_ids: selectedRoles,
          team_ids: selectedTeams,
          active: true,
          version: expectedVersion
        };
        await api.saveUser(userData, expectedVersion);
      } else if (type === 'team') {
        const selectedRoles = Array.from(document.querySelectorAll('input[name="mTeamRoles"]:checked')).map((cb) => cb.value);
        const teamData = {
          id: document.getElementById('mID').value.trim(),
          name: document.getElementById('mName').value.trim(),
          description: document.getElementById('mDescription').value.trim(),
          role_ids: selectedRoles,
          version: expectedVersion
        };
        await api.saveTeam(teamData, expectedVersion);
      } else if (type === 'role') {
        const roleData = {
          id: document.getElementById('mID').value.trim(),
          name: document.getElementById('mName').value.trim(),
          description: document.getElementById('mDescription').value.trim(),
          permissions: splitCSV(document.getElementById('mPermissions').value),
          version: expectedVersion
        };
        await api.saveRole(roleData, expectedVersion);
      }

      closeModal();
      showToast('Saved changes successfully', 'success');
      loadCurrentTabData();
    } catch (err) {
      if (!err.message || !err.message.includes('cas_conflict')) {
        showToast(`Save failed: ${err.message}`, 'error');
      }
    }
  }

  // Initial boot
  requireAuthentication();
  switchTab('overview');
});
