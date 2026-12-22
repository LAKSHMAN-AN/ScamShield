package com.scamshield.security;

import com.scamshield.config.AppProperties;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Date;

@Service
public class JwtService {

    private static final Logger log = LoggerFactory.getLogger(JwtService.class);

    private final AppProperties appProperties;
    private SecretKey signingKey;

    public JwtService(AppProperties appProperties) {
        this.appProperties = appProperties;
    }

    @PostConstruct
    void init() {
        String configured = appProperties.getJwt().getSecret();
        byte[] keyBytes;
        if (configured == null || configured.isBlank()) {
            // Never hardcode a production secret; generate an ephemeral CSPRNG key if unset and warn clearly.
            keyBytes = new byte[48];
            new SecureRandom().nextBytes(keyBytes);
            log.warn("JWT_SECRET environment variable is not set. Using an ephemeral runtime key (sessions will reset on restart). Set JWT_SECRET in .env for persistent sessions.");
        } else {
            keyBytes = tryDecodeBase64OrUtf8(configured.trim());
            if (keyBytes.length < 32) {
                throw new IllegalStateException("JWT_SECRET must be at least 32 bytes (256 bits) long.");
            }
        }
        this.signingKey = Keys.hmacShaKeyFor(keyBytes);
    }

    private byte[] tryDecodeBase64OrUtf8(String raw) {
        try {
            byte[] decoded = Base64.getDecoder().decode(raw);
            if (decoded.length >= 32) return decoded;
        } catch (IllegalArgumentException ignored) {
            // Fall back to raw UTF-8 bytes
        }
        return raw.getBytes(StandardCharsets.UTF_8);
    }

    public String generateToken(UserPrincipal principal) {
        Date now = new Date();
        Date expiry = new Date(now.getTime() + appProperties.getJwt().getExpirationMs());
        return Jwts.builder()
                .subject(principal.getEmail())
                .claim("uid", principal.getId())
                .claim("role", principal.getRoleName())
                .claim("name", principal.getFullName())
                .issuedAt(now)
                .expiration(expiry)
                .signWith(signingKey)
                .compact();
    }

    public String extractEmail(String token) {
        return parseClaims(token).getSubject();
    }

    public boolean isValid(String token) {
        try {
            Claims claims = parseClaims(token);
            return claims.getExpiration() != null && claims.getExpiration().after(new Date());
        } catch (JwtException | IllegalArgumentException ex) {
            return false;
        }
    }

    public long getExpirationMs() {
        return appProperties.getJwt().getExpirationMs();
    }

    private Claims parseClaims(String token) {
        return Jwts.parser()
                .verifyWith(signingKey)
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }
}
