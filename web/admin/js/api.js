class AuthPoleAPI {
  constructor(getApiHostFn, getOrganizationFn, getAdminTokenFn, onCASConflictFn, onUnauthorizedFn) {
    this.getApiHost = getApiHostFn;
    this.getOrganization = getOrganizationFn;
    this.getAdminToken = getAdminTokenFn;
    this.onCASConflict = onCASConflictFn;
    this.onUnauthorized = onUnauthorizedFn;
  }

  async request(endpoint, options = {}) {
    const apiHost = this.getApiHost().replace(/\/$/, '');
    const url = `${apiHost}${endpoint}`;

    const headers = { ...(options.headers || {}) };
    headers['X-Organization-ID'] = this.getOrganization() || 'default';

    const adminToken = this.getAdminToken ? this.getAdminToken() : '';
    if (adminToken && !headers['Authorization']) {
      headers['Authorization'] = `Bearer ${adminToken}`;
    }

    if (!headers['Content-Type'] && options.body && typeof options.body === 'string') {
      headers['Content-Type'] = 'application/json';
    }

    const config = {
      ...options,
      headers
    };

    try {
      const response = await fetch(url, config);
      const versionHeader = response.headers.get('ETag');

      if (response.status === 401) {
        if (this.onUnauthorized && !options.skipUnauthorizedHook) {
          this.onUnauthorized();
        }
        throw new Error('Unauthorized: invalid or expired admin session');
      }

      if (response.status === 409) {
        if (this.onCASConflict) {
          this.onCASConflict();
        }
        throw new Error('cas_conflict: object version has changed');
      }

      if (!response.ok) {
        let errMsg = `Request failed with status ${response.status}`;
        try {
          const errJson = await response.json();
          if (errJson.message) errMsg = errJson.message;
        } catch (_) {}
        throw new Error(errMsg);
      }

      const contentType = response.headers.get('content-type');
      if (contentType && contentType.includes('application/json')) {
        const data = await response.json();
        return { data, version: versionHeader };
      }

      const text = await response.text();
      return { data: text, version: versionHeader };
    } catch (err) {
      if (err.message && err.message.includes('cas_conflict')) {
        throw err;
      }
      console.error(`API Error on ${endpoint}:`, err);
      throw err;
    }
  }

  // Organizations API
  async getOrganizations(opts = {}) { return this.request('/api/v1/organizations', opts); }
  async getUserOrganizations() { return this.request('/api/v1/user/organizations'); }
  async getOrganization(id) { return this.request(`/api/v1/organizations/${encodeURIComponent(id)}`); }
  async saveOrganization(org, expectedVersion) {
    return this.request('/api/v1/organizations', {
      method: 'POST',
      headers: expectedVersion ? { 'X-Expected-Version': expectedVersion } : {},
      body: JSON.stringify(org)
    });
  }

  // Applications API
  async getApps() { return this.request('/api/v1/apps'); }
  async saveApp(app, expectedVersion) {
    return this.request('/api/v1/apps', {
      method: 'POST',
      headers: expectedVersion ? { 'X-Expected-Version': expectedVersion } : {},
      body: JSON.stringify(app)
    });
  }

  // Upstream IDPs API
  async getIDPs() { return this.request('/api/v1/idps'); }
  async saveIDP(idp, expectedVersion) {
    return this.request('/api/v1/idps', {
      method: 'POST',
      headers: expectedVersion ? { 'X-Expected-Version': expectedVersion } : {},
      body: JSON.stringify(idp)
    });
  }

  // Token Profiles API (token lifetimes & refresh-token policy, attached to apps)
  async getTokenProfiles() { return this.request('/api/v1/token-profiles'); }
  async getBuiltinTokenProfile() { return this.request('/api/v1/token-profiles/_builtin'); }
  async saveTokenProfile(profile, expectedVersion) {
    return this.request('/api/v1/token-profiles', {
      method: 'POST',
      headers: expectedVersion ? { 'X-Expected-Version': expectedVersion } : {},
      body: JSON.stringify(profile)
    });
  }
  async deleteTokenProfile(id, expectedVersion) {
    return this.request(`/api/v1/token-profiles/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: expectedVersion ? { 'X-Expected-Version': expectedVersion } : {}
    });
  }

  // Keys & JWKS API
  async getKeys() { return this.request('/api/v1/keys'); }
  async generateKey(appID) {
    return this.request(`/api/v1/keys?app_id=${encodeURIComponent(appID || '')}`, { method: 'POST' });
  }
  async getJWKS() {
    return this.request(`/.well-known/jwks.json?organization=${encodeURIComponent(this.getOrganization() || 'default')}`);
  }

  // RBAC API
  async getUsers() { return this.request('/api/v1/admin/users'); }
  async saveUser(user, expectedVersion) {
    return this.request('/api/v1/admin/users', {
      method: 'POST',
      headers: expectedVersion ? { 'X-Expected-Version': expectedVersion } : {},
      body: JSON.stringify(user)
    });
  }
  async inviteUser(user) {
    return this.request('/api/v1/admin/users/invite', {
      method: 'POST',
      body: JSON.stringify(user)
    });
  }

  async getTeams() { return this.request('/api/v1/admin/teams'); }
  async saveTeam(team, expectedVersion) {
    return this.request('/api/v1/admin/teams', {
      method: 'POST',
      headers: expectedVersion ? { 'X-Expected-Version': expectedVersion } : {},
      body: JSON.stringify(team)
    });
  }

  async getRoles() { return this.request('/api/v1/admin/roles'); }
  async saveRole(role, expectedVersion) {
    return this.request('/api/v1/admin/roles', {
      method: 'POST',
      headers: expectedVersion ? { 'X-Expected-Version': expectedVersion } : {},
      body: JSON.stringify(role)
    });
  }

  // SPIFFE M2M Workloads & Trust Bundle API
  async getWorkloads() { return this.request('/api/v1/admin/spiffe/workloads'); }
  async saveWorkload(workload, expectedVersion) {
    return this.request('/api/v1/admin/spiffe/workloads', {
      method: 'POST',
      headers: expectedVersion ? { 'X-Expected-Version': expectedVersion } : {},
      body: JSON.stringify(workload)
    });
  }
  async getSPIFFEBundle() {
    return this.request(`/.well-known/spiffe/bundle?organization=${encodeURIComponent(this.getOrganization() || 'default')}`);
  }

  // Access Path Token Validation (enforces X-Expected-Audience)
  async validateToken(token, expectedAudience, appID) {
    const apiHost = this.getApiHost().replace(/\/$/, '');
    const headers = {
      'Authorization': `Bearer ${token}`,
      'X-Organization-ID': this.getOrganization() || 'default',
      'X-Expected-Audience': expectedAudience || ''
    };
    if (appID) {
      headers['X-App-ID'] = appID;
    }

    const start = performance.now();
    const res = await fetch(`${apiHost}/api/v1/auth/validate`, {
      method: 'GET',
      headers
    });
    const latencyMs = Math.round((performance.now() - start) * 10) / 10;

    let data;
    try {
      data = await res.json();
    } catch (_) {
      data = { error: 'parse_error', message: `HTTP ${res.status}` };
    }
    return { ok: res.ok, status: res.status, latencyMs, data };
  }
}
