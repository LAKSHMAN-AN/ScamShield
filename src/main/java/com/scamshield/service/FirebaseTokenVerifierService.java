package com.scamshield.service;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.scamshield.config.AppProperties;
import com.scamshield.exception.ApiException;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Verifies Firebase Auth ID tokens strictly following Google's RS256 specification
 * using Google's live X.509 public certificates (no heavy Admin SDK dependency required).
 */
@Service
public class FirebaseTokenVerifierService {

    private static final Logger log = LoggerFactory.getLogger(FirebaseTokenVerifierService.class);
    private static final URI GOOGLE_CERTS_URI = URI.create(
            "https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com");
    private static final Pattern MAX_AGE_PATTERN = Pattern.compile("max-age=(\\d+)");

    private final AppProperties appProperties;
    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;
    private final CertFetcher certFetcher;

    private volatile Map<String, PublicKey> cachedKeys = Collections.emptyMap();
    private volatile Instant cacheExpiresAt = Instant.EPOCH;

    @FunctionalInterface
    interface CertFetcher {
        CachedCertBundle fetch() throws Exception;
    }

    record CachedCertBundle(Map<String, PublicKey> keys, Instant expiresAt) {}

    @Autowired
    public FirebaseTokenVerifierService(AppProperties appProperties, ObjectMapper objectMapper) {
        this.appProperties = appProperties;
        this.objectMapper = objectMapper;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(8))
                .build();
        this.certFetcher = this::fetchGooglePublicKeys;
    }

    // Package-private constructor for unit tests
    FirebaseTokenVerifierService(AppProperties appProperties, ObjectMapper objectMapper, CertFetcher certFetcher) {
        this.appProperties = appProperties;
        this.objectMapper = objectMapper;
        this.httpClient = null;
        this.certFetcher = certFetcher;
    }

    public boolean isConfigured() {
        return appProperties.getFirebase().isConfigured();
    }

    public Map<String, String> getPublicClientConfig() {
        return appProperties.getFirebase().publicClientConfig();
    }

    /**
     * Verifies the given Firebase ID token and returns the verified E.164 phone number.
     */
    public String verifyPhoneIdToken(String idToken) {
        if (!isConfigured()) {
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "FIREBASE_NOT_CONFIGURED",
                    "Firebase Phone Auth is not configured yet. Set FIREBASE_API_KEY and FIREBASE_PROJECT_ID on the server.");
        }
        if (idToken == null || idToken.isBlank()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_FIREBASE_TOKEN",
                    "Missing Firebase verification token.");
        }

        String[] parts = idToken.split("\\.");
        if (parts.length != 3) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_FIREBASE_TOKEN",
                    "Malformed Firebase verification token.");
        }

        Map<String, Object> header = decodeJsonSegment(parts[0]);
        Object alg = header.get("alg");
        Object kidObj = header.get("kid");
        if (!"RS256".equals(alg) || !(kidObj instanceof String kid) || kid.isBlank()) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_FIREBASE_TOKEN",
                    "Unsupported Firebase token signing header.");
        }

        PublicKey key = resolveKey(kid);
        String projectId = appProperties.getFirebase().getProjectId().trim();
        String expectedIssuer = "https://securetoken.google.com/" + projectId;

        Jws<Claims> parsed;
        try {
            parsed = Jwts.parser()
                    .verifyWith(key)
                    .requireIssuer(expectedIssuer)
                    .requireAudience(projectId)
                    .clockSkewSeconds(60)
                    .build()
                    .parseSignedClaims(idToken);
        } catch (JwtException | IllegalArgumentException ex) {
            log.warn("Firebase ID token verification failed: {}", ex.getMessage());
            throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_FIREBASE_TOKEN",
                    "Mobile verification token is invalid or expired. Please request a new OTP.");
        }

        Claims claims = parsed.getPayload();
        Instant now = Instant.now();

        String subject = claims.getSubject();
        if (subject == null || subject.isBlank() || subject.length() > 128) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_FIREBASE_TOKEN",
                    "Invalid Firebase token subject.");
        }

        if (claims.getIssuedAt() != null && claims.getIssuedAt().toInstant().isAfter(now.plusSeconds(60))) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_FIREBASE_TOKEN",
                    "Firebase verification token is not yet valid.");
        }

        Object authTimeObj = claims.get("auth_time");
        if (!(authTimeObj instanceof Number authTimeNum)) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_FIREBASE_TOKEN",
                    "Firebase token missing auth_time claim.");
        }
        Instant authTime = Instant.ofEpochSecond(authTimeNum.longValue());
        long maxAge = Math.max(120L, appProperties.getFirebase().getMaxAuthAgeSeconds());
        if (authTime.isAfter(now.plusSeconds(60)) || authTime.isBefore(now.minusSeconds(maxAge))) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "FIREBASE_TOKEN_EXPIRED",
                    "SMS verification expired. Please request a fresh OTP code.");
        }

        Object firebaseClaimObj = claims.get("firebase");
        if (!(firebaseClaimObj instanceof Map<?, ?> firebaseClaim)
                || !"phone".equals(firebaseClaim.get("sign_in_provider"))) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_AUTH_PROVIDER",
                    "Firebase token was not issued via SMS Phone verification.");
        }

        Object phoneObj = claims.get("phone_number");
        if (!(phoneObj instanceof String phone) || !phone.matches("^\\+[1-9]\\d{7,14}$")) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "PHONE_MISSING",
                    "Verified mobile number is missing from the Firebase token.");
        }
        return phone;
    }

    private PublicKey resolveKey(String kid) {
        Map<String, PublicKey> keys = getKeys(false);
        PublicKey key = keys.get(kid);
        if (key == null) {
            // Google rotates certificates occasionally; force one refresh on miss.
            keys = getKeys(true);
            key = keys.get(kid);
        }
        if (key == null) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "UNKNOWN_FIREBASE_KEY",
                    "Unable to verify Firebase signing key. Please try again.");
        }
        return key;
    }

    private Map<String, PublicKey> getKeys(boolean forceRefresh) {
        Instant now = Instant.now();
        if (!forceRefresh && !cachedKeys.isEmpty() && now.isBefore(cacheExpiresAt)) {
            return cachedKeys;
        }
        synchronized (this) {
            if (!forceRefresh && !cachedKeys.isEmpty() && Instant.now().isBefore(cacheExpiresAt)) {
                return cachedKeys;
            }
            try {
                CachedCertBundle bundle = certFetcher.fetch();
                this.cachedKeys = bundle.keys();
                this.cacheExpiresAt = bundle.expiresAt();
                return this.cachedKeys;
            } catch (Exception ex) {
                log.error("Failed to fetch Firebase public certificates: {}", ex.getMessage());
                if (!cachedKeys.isEmpty()) {
                    return cachedKeys;
                }
                throw new ApiException(HttpStatus.BAD_GATEWAY, "FIREBASE_CERTS_UNAVAILABLE",
                        "Could not verify SMS token with Google right now. Please try again.");
            }
        }
    }

    private CachedCertBundle fetchGooglePublicKeys() throws Exception {
        HttpRequest req = HttpRequest.newBuilder(GOOGLE_CERTS_URI)
                .GET()
                .timeout(Duration.ofSeconds(10))
                .build();
        HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        if (resp.statusCode() != 200) {
            throw new IllegalStateException("Google certs endpoint returned HTTP " + resp.statusCode());
        }
        Map<String, String> pemMap = objectMapper.readValue(resp.body(), new TypeReference<>() {});
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        Map<String, PublicKey> keys = new HashMap<>();
        for (Map.Entry<String, String> entry : pemMap.entrySet()) {
            try (ByteArrayInputStream in = new ByteArrayInputStream(entry.getValue().getBytes(StandardCharsets.UTF_8))) {
                X509Certificate cert = (X509Certificate) cf.generateCertificate(in);
                keys.put(entry.getKey(), cert.getPublicKey());
            }
        }
        long maxAgeSeconds = 3600L;
        String cacheControl = resp.headers().firstValue("cache-control").orElse("");
        Matcher m = MAX_AGE_PATTERN.matcher(cacheControl);
        if (m.find()) {
            maxAgeSeconds = Math.max(300L, Math.min(86400L, Long.parseLong(m.group(1))));
        }
        return new CachedCertBundle(Collections.unmodifiableMap(keys), Instant.now().plusSeconds(maxAgeSeconds));
    }

    private Map<String, Object> decodeJsonSegment(String base64Url) {
        try {
            byte[] decoded = Base64.getUrlDecoder().decode(base64Url);
            return objectMapper.readValue(decoded, new TypeReference<>() {});
        } catch (Exception ex) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_FIREBASE_TOKEN",
                    "Malformed Firebase token header.");
        }
    }
}
