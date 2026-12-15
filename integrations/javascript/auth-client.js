// JavaScript / TypeScript client for the auth infrastructure.
// Framework-agnostic: works with vanilla JS, React, Vue, Angular, etc.

export class AuthClient {
  constructor({ baseUrl, appId }) {
    this.baseUrl = baseUrl.replace(/\/$/, "");
    this.appId = appId;
    this.accessToken = null;
    this.refreshToken = null;
  }

  headers(extra = {}) {
    const h = { "Content-Type": "application/json", ...extra };
    if (this.appId) h["X-App-Id"] = this.appId;
    if (this.accessToken) h["Authorization"] = `Bearer ${this.accessToken}`;
    return h;
  }

  async request(path, { method = "GET", body, headers = {} } = {}) {
    const res = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers: this.headers(headers),
      body: body ? JSON.stringify(body) : undefined,
    });
    const data = res.status === 204 ? null : await res.json().catch(() => null);
    if (!res.ok) {
      const err = new Error(data?.message || `Request failed ${res.status}`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  async register(email, password) {
    return this.request("/api/v1/auth/register", {
      method: "POST",
      body: { email, password },
    });
  }

  async login(email, password) {
    const data = await this.request("/api/v1/auth/login", {
      method: "POST",
      body: { email, password },
    });
    this.accessToken = data.tokens.access_token;
    this.refreshToken = data.tokens.refresh_token;
    return data;
  }

  async logout() {
    const sessions = await this.request("/api/v1/sessions", { method: "GET" });
    for (const s of sessions || []) {
      await this.request(`/api/v1/sessions/${s.id}`, { method: "DELETE" });
    }
    this.accessToken = null;
    this.refreshToken = null;
  }

  async refresh() {
    const data = await this.request("/api/v1/auth/refresh", {
      method: "POST",
      body: { refresh_token: this.refreshToken },
    });
    this.accessToken = data.tokens.access_token;
    this.refreshToken = data.tokens.refresh_token;
    return data;
  }

  async getMe() {
    return this.request("/api/v1/users/me");
  }

  async forgotPassword(email) {
    return this.request("/api/v1/auth/forgot-password", {
      method: "POST",
      body: { email },
    });
  }

  async resetPassword(token, password) {
    return this.request("/api/v1/auth/reset-password", {
      method: "POST",
      body: { token, password },
    });
  }

  async verifyEmail(token) {
    return this.request("/api/v1/auth/verify-email", {
      method: "POST",
      body: { token },
    });
  }

  async listSessions() {
    return this.request("/api/v1/sessions", { method: "GET" });
  }

  async revokeSession(sessionId) {
    return this.request(`/api/v1/sessions/${sessionId}`, { method: "DELETE" });
  }
}

// Usage example:
// const auth = new AuthClient({ baseUrl: "http://localhost:8000", appId: "my-client-id" });
// await auth.login("alice@example.com", "password123456");
// const me = await auth.getMe();
