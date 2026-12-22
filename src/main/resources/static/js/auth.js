/**
 * SCAMSHIELD Auth & Session Manager
 */
window.Auth = (() => {
  const cfg = window.SCAMSHIELD_CONFIG;

  function getToken() {
    try { return localStorage.getItem(cfg.TOKEN_KEY) || ""; } catch { return ""; }
  }

  function getUser() {
    try {
      const raw = localStorage.getItem(cfg.USER_KEY);
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  }

  function setSession(token, user) {
    try {
      localStorage.setItem(cfg.TOKEN_KEY, token);
      localStorage.setItem(cfg.USER_KEY, JSON.stringify(user));
    } catch {
      // Ignore storage quota issues gracefully
    }
  }

  function updateUser(user) {
    try { localStorage.setItem(cfg.USER_KEY, JSON.stringify(user)); } catch {}
  }

  function clearSession() {
    try {
      localStorage.removeItem(cfg.TOKEN_KEY);
      localStorage.removeItem(cfg.USER_KEY);
    } catch {}
  }

  function isAuthenticated() {
    return Boolean(getToken() && getUser());
  }

  function isAdmin() {
    const u = getUser();
    return Boolean(u && u.role === "ROLE_ADMIN");
  }

  function requireAuth() {
    if (!isAuthenticated()) {
      const next = encodeURIComponent(window.location.pathname + window.location.search);
      window.location.replace(`/login?next=${next}`);
      return false;
    }
    return true;
  }

  function requireAdmin() {
    if (!requireAuth()) return false;
    if (!isAdmin()) {
      window.location.replace("/dashboard?denied=admin");
      return false;
    }
    return true;
  }

  async function logout() {
    try {
      if (getToken()) {
        await window.Api.post("/auth/logout", {});
      }
    } catch {
      // Always clear local session even if backend is temporarily unreachable
    }
    clearSession();
    window.location.href = "/login?loggedOut=1";
  }

  return { getToken, getUser, setSession, updateUser, clearSession, isAuthenticated, isAdmin, requireAuth, requireAdmin, logout };
})();
