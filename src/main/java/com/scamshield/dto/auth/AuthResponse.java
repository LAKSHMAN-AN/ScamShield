package com.scamshield.dto.auth;

public record AuthResponse(
        String token,
        String tokenType,
        long expiresInMs,
        UserProfileResponse user
) {}
