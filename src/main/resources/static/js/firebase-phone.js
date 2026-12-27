// Shared Firebase Phone Auth helper (loads SDK lazily only when Mobile SMS OTP uses Firebase)
window.FirebasePhone = (() => {
  const SDK_VERSION = "10.14.1";
  let sdkPromise = null;
  let initializedProjectId = null;
  let recaptchaVerifier = null;
  let recaptchaContainerId = null;

  function loadScript(src) {
    return new Promise((resolve, reject) => {
      const existing = document.querySelector(`script[src="${src}"]`);
      if (existing) {
        if (existing.dataset.loaded === "true") return resolve();
        existing.addEventListener("load", () => resolve(), { once: true });
        existing.addEventListener("error", () => reject(new Error("Failed to load Firebase SDK.")), { once: true });
        return;
      }
      const s = document.createElement("script");
      s.src = src;
      s.async = true;
      s.crossOrigin = "anonymous";
      s.addEventListener("load", () => {
        s.dataset.loaded = "true";
        resolve();
      }, { once: true });
      s.addEventListener("error", () => reject(new Error("Could not load Firebase Auth SDK from Google CDN.")), { once: true });
      document.head.appendChild(s);
    });
  }

  async function ensureSdk(firebaseConfig) {
    if (!firebaseConfig || !firebaseConfig.apiKey || !firebaseConfig.projectId) {
      throw new Error("Firebase Phone Auth is not configured on the server yet.");
    }
    if (!sdkPromise) {
      sdkPromise = (async () => {
        await loadScript(`https://www.gstatic.com/firebasejs/${SDK_VERSION}/firebase-app-compat.js`);
        await loadScript(`https://www.gstatic.com/firebasejs/${SDK_VERSION}/firebase-auth-compat.js`);
      })().catch(err => {
        sdkPromise = null;
        throw err;
      });
    }
    await sdkPromise;
    if (!window.firebase) {
      throw new Error("Firebase SDK failed to initialize.");
    }
    if (!window.firebase.apps.length) {
      window.firebase.initializeApp(firebaseConfig);
      initializedProjectId = firebaseConfig.projectId;
    } else if (initializedProjectId !== firebaseConfig.projectId) {
      throw new Error("Firebase project mismatch. Please refresh the page.");
    }
    return window.firebase.auth();
  }

  function normalizePhone(raw) {
    const stripped = String(raw || "").trim().replace(/[\s\-()]/g, "");
    let normalized = "";
    if (stripped.startsWith("+")) {
      normalized = stripped;
    } else if (stripped.startsWith("00") && stripped.length > 8) {
      normalized = "+" + stripped.substring(2);
    } else if (/^[6-9]\d{9}$/.test(stripped)) {
      normalized = "+91" + stripped;
    } else if (/^\d{11,15}$/.test(stripped)) {
      normalized = "+" + stripped;
    }
    if (!/^\+[1-9]\d{7,14}$/.test(normalized)) {
      throw new Error("Enter a valid mobile number with country code (e.g. +91 9876543210 or 9876543210).");
    }
    return normalized;
  }

  function clearRecaptcha() {
    if (recaptchaVerifier) {
      try { recaptchaVerifier.clear(); } catch (_) {}
      recaptchaVerifier = null;
    }
    if (recaptchaContainerId) {
      const el = document.getElementById(recaptchaContainerId);
      if (el) el.innerHTML = "";
    }
  }

  function getVerifier(auth, containerId) {
    clearRecaptcha();
    recaptchaContainerId = containerId;
    const el = document.getElementById(containerId);
    if (!el) {
      throw new Error("reCAPTCHA container missing.");
    }
    recaptchaVerifier = new window.firebase.auth.RecaptchaVerifier(containerId, {
      size: "invisible",
      callback: () => {},
      "expired-callback": () => { clearRecaptcha(); }
    });
    return recaptchaVerifier;
  }

  function friendlyError(err) {
    const code = err?.code || "";
    switch (code) {
      case "auth/billing-not-enabled":
        return "Firebase SMS requires upgrading to the Blaze plan (first 10 real SMS/day are FREE). Open Firebase Console → Upgrade to Blaze.";
      case "auth/operation-not-allowed":
        return "Phone sign-in is disabled in Firebase Console. Enable Authentication → Sign-in method → Phone.";
      case "auth/unauthorized-domain":
        return `This domain (${location.hostname}) is not authorized in Firebase Console → Authentication → Settings → Authorized domains.`;
      case "auth/invalid-phone-number":
        return "Invalid mobile number format. Include country code (e.g. +91 9876543210).";
      case "auth/too-many-requests":
        return "Too many SMS requests from this device or number. Please wait a few minutes and try again.";
      case "auth/quota-exceeded":
        return "Daily free Firebase SMS quota reached. Try Email OTP or wait for the daily reset.";
      case "auth/invalid-verification-code":
        return "Incorrect 6-digit SMS OTP code. Please check your Messages app and try again.";
      case "auth/code-expired":
        return "This SMS OTP has expired. Please tap 'Send OTP' to get a fresh code.";
      case "auth/captcha-check-failed":
        return "reCAPTCHA verification failed. Check authorized domains in Firebase Console and try again.";
      case "auth/network-request-failed":
        return "Network error contacting Firebase. Check your internet connection and try again.";
      default:
        return err?.message || "Firebase Phone Auth failed. Please try again.";
    }
  }

  async function sendOtp(firebaseConfig, rawPhone, containerId) {
    const phoneNumber = normalizePhone(rawPhone);
    const auth = await ensureSdk(firebaseConfig);
    try {
      const verifier = getVerifier(auth, containerId);
      const confirmationResult = await auth.signInWithPhoneNumber(phoneNumber, verifier);
      return { phoneNumber, confirmationResult };
    } catch (err) {
      clearRecaptcha();
      throw new Error(friendlyError(err));
    }
  }

  async function confirmOtp(confirmationResult, code) {
    if (!confirmationResult) {
      throw new Error("Please tap 'Send OTP' first to receive a 6-digit SMS code.");
    }
    try {
      const cred = await confirmationResult.confirm(String(code || "").trim());
      const idToken = await cred.user.getIdToken(true);
      try { await window.firebase.auth().signOut(); } catch (_) {}
      clearRecaptcha();
      return idToken;
    } catch (err) {
      throw new Error(friendlyError(err));
    }
  }

  return { normalizePhone, sendOtp, confirmOtp, clearRecaptcha };
})();
