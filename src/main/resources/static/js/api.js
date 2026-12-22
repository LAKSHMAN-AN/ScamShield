/**
 * SCAMSHIELD Resilient API Client
 * Features:
 * - Automatic JWT Authorization header
 * - Automatic retry with exponential backoff on transient failures
 * - Live backend health monitoring & online/offline status recovery
 * - Friendly error messages (never leaves a blank page!)
 */
window.Api = (() => {
  const cfg = window.SCAMSHIELD_CONFIG;
  let backendState = "checking"; // checking | online | degraded | offline
  let lastHealth = null;
  let pollTimer = null;
  const listeners = new Set();

  function notifyHealth() {
    listeners.forEach(fn => {
      try { fn(backendState, lastHealth); } catch {}
    });
    updateStatusElements();
  }

  function onHealthChange(fn) {
    listeners.add(fn);
    fn(backendState, lastHealth);
    return () => listeners.delete(fn);
  }

  function updateStatusElements() {
    document.querySelectorAll("[data-backend-status]").forEach(el => {
      el.classList.remove("offline", "degraded");
      const label = el.querySelector(".status-label") || el;
      if (backendState === "online") {
        label.textContent = "Backend Online";
        el.title = lastHealth ? `Uptime: ${lastHealth.uptimeFormatted} | DB: ${lastHealth.database?.status}` : "Connected";
      } else if (backendState === "degraded") {
        el.classList.add("degraded");
        label.textContent = "DB Degraded";
        el.title = "Backend reachable, database temporarily unavailable";
      } else if (backendState === "offline") {
        el.classList.add("offline");
        label.textContent = "Backend Offline";
        el.title = "Attempting automatic reconnection…";
      } else {
        label.textContent = "Connecting…";
      }
    });

    const banner = document.getElementById("ss-connection-banner");
    if (banner) {
      if (backendState === "offline") {
        banner.classList.add("show");
        banner.querySelector(".banner-msg").textContent =
          "Backend temporarily unreachable. SCAMSHIELD is retrying automatically…";
      } else if (backendState === "degraded") {
        banner.classList.add("show");
        banner.querySelector(".banner-msg").textContent =
          "Database connection degraded. Verify MySQL is running on port 3306.";
      } else {
        banner.classList.remove("show");
      }
    }
  }

  async function checkHealth() {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      const res = await fetch(cfg.HEALTH_URL, { cache: "no-store", signal: controller.signal });
      const data = await res.json().catch(() => null);
      if (data && data.status === "UP") {
        const wasOffline = backendState === "offline";
        backendState = "online";
        lastHealth = data;
        notifyHealth();
        if (wasOffline && window.UI) {
          window.UI.toast("Reconnected to SCAMSHIELD backend.", "success");
        }
      } else if (res.status === 503 || (data && data.status === "DEGRADED")) {
        backendState = "degraded";
        lastHealth = data;
        notifyHealth();
      } else {
        backendState = "offline";
        notifyHealth();
      }
    } catch {
      backendState = "offline";
      notifyHealth();
    } finally {
      clearTimeout(timer);
    }
  }

  function startHealthMonitor() {
    if (pollTimer) return;
    checkHealth();
    pollTimer = setInterval(checkHealth, cfg.HEALTH_POLL_MS);
    window.addEventListener("online", checkHealth);
    window.addEventListener("offline", () => { backendState = "offline"; notifyHealth(); });
  }

  async function request(path, options = {}, retryLeft = null) {
    const method = (options.method || "GET").toUpperCase();
    const retries = retryLeft !== null ? retryLeft : (method === "GET" ? cfg.RETRY_COUNT : 0);
    const isFormData = options.body instanceof FormData;

    const headers = Object.assign({}, options.headers || {});
    const token = window.Auth.getToken();
    if (token && !headers["Authorization"]) {
      headers["Authorization"] = `Bearer ${token}`;
    }
    if (!isFormData && options.body && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), options.timeoutMs || cfg.REQUEST_TIMEOUT_MS);

    try {
      const response = await fetch(cfg.API_BASE_URL + path, {
        ...options,
        method,
        headers,
        body: isFormData ? options.body : (options.body && typeof options.body !== "string" ? JSON.stringify(options.body) : options.body),
        signal: controller.signal
      });
      clearTimeout(timeoutId);

      // Update live health on any successful server response
      if (backendState === "offline") {
        backendState = "online";
        notifyHealth();
      }

      if (options.rawResponse) {
        if (!response.ok) {
          const errJson = await response.json().catch(() => ({}));
          const err = new Error(errJson.message || `Request failed (${response.status})`);
          err.status = response.status;
          err.code = errJson.code || "HTTP_ERROR";
          throw err;
        }
        return response;
      }

      const payload = await response.json().catch(() => null);
      if (!response.ok) {
        if (response.status === 401 && !path.startsWith("/auth/login") && !path.startsWith("/auth/register")) {
          window.Auth.clearSession();
          if (!window.location.pathname.startsWith("/login") && !window.location.pathname.startsWith("/register") && window.location.pathname !== "/") {
            window.location.replace("/login?expired=1");
          }
        }
        const err = new Error((payload && payload.message) || `Request failed with status ${response.status}`);
        err.status = response.status;
        err.code = payload && payload.code;
        err.fieldErrors = payload && payload.fieldErrors;
        throw err;
      }
      return payload;
    } catch (err) {
      clearTimeout(timeoutId);
      const isNetworkOrAbort = err.name === "AbortError" || err instanceof TypeError;
      if (isNetworkOrAbort) {
        backendState = "offline";
        notifyHealth();
        if (retries > 0) {
          const delay = cfg.RETRY_BASE_DELAY_MS * (cfg.RETRY_COUNT - retries + 1);
          await new Promise(r => setTimeout(r, delay));
          return request(path, options, retries - 1);
        }
        const friendly = new Error("Unable to reach the SCAMSHIELD backend server. Please confirm it is running on http://localhost:8088 — we will reconnect automatically.");
        friendly.code = "CONNECTION_ERROR";
        throw friendly;
      }
      throw err;
    }
  }

  return {
    get: (path) => request(path, { method: "GET" }),
    post: (path, body) => request(path, { method: "POST", body }),
    put: (path, body) => request(path, { method: "PUT", body }),
    patch: (path, body) => request(path, { method: "PATCH", body }),
    del: (path) => request(path, { method: "DELETE" }),
    upload: (path, formData) => request(path, { method: "POST", body: formData, timeoutMs: 25000 }),
    downloadRaw: (path) => request(path, { method: "GET", rawResponse: true, timeoutMs: 25000 }),
    checkHealth,
    startHealthMonitor,
    onHealthChange,
    getState: () => ({ state: backendState, health: lastHealth })
  };
})();
