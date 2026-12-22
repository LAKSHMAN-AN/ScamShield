/**
 * SCAMSHIELD Frontend Runtime Configuration
 * Single-origin serving from Spring Boot keeps localhost URLs completely consistent.
 */
window.SCAMSHIELD_CONFIG = {
  APP_NAME: "SCAMSHIELD",
  TAGLINE: "Think Before You Click. Stay One Step Ahead.",
  API_BASE_URL: window.location.origin + "/api",
  HEALTH_URL: window.location.origin + "/api/health",
  HEALTH_POLL_MS: 20000,
  REQUEST_TIMEOUT_MS: 15000,
  RETRY_COUNT: 2,
  RETRY_BASE_DELAY_MS: 550,
  TOKEN_KEY: "scamshield_jwt_token",
  USER_KEY: "scamshield_user_profile",
  MAX_QR_BYTES: 5 * 1024 * 1024
};
