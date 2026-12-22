package com.scamshield.dto.auth;

import java.time.Instant;

public record UserProfileResponse(
        Long id,
        String fullName,
        String email,
        String organization,
        String role,
        boolean enabled,
        boolean accountLocked,
        Instant lastLoginAt,
        Instant createdAt
) {}
