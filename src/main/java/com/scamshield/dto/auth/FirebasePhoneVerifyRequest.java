package com.scamshield.dto.auth;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record FirebasePhoneVerifyRequest(
        @NotBlank(message = "Firebase verification token is required")
        @Size(min = 20, max = 8192, message = "Invalid Firebase verification token")
        String idToken,

        @NotBlank(message = "Password is required")
        @Size(min = 8, max = 72, message = "Password must be at least 8 characters")
        String password,

        @Size(max = 120, message = "Full name must be under 120 characters")
        String fullName,

        @Size(max = 150, message = "Organization name must be under 150 characters")
        String organization
) {}
