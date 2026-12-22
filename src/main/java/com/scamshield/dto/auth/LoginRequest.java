package com.scamshield.dto.auth;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record LoginRequest(
        @NotBlank(message = "Email address is required")
        @Email(message = "Please enter a valid email address")
        String email,

        @NotBlank(message = "Password is required")
        @Size(min = 8, max = 72, message = "Password must be at least 8 characters")
        String password,

        @Size(max = 120, message = "Full name must be under 120 characters")
        String fullName
) {
    public LoginRequest(String email, String password) {
        this(email, password, null);
    }
}
