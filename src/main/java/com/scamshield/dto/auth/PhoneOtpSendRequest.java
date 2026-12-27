package com.scamshield.dto.auth;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record PhoneOtpSendRequest(
        @NotBlank(message = "Please enter your mobile number")
        @Size(min = 8, max = 20, message = "Enter a valid mobile number (e.g. +919876543210)")
        String phoneNumber,

        @NotBlank(message = "Password is required")
        @Size(min = 8, max = 72, message = "Password must be at least 8 characters")
        String password,

        @Size(max = 120, message = "Full name must be under 120 characters")
        String fullName,

        @Size(max = 150, message = "Organization name must be under 150 characters")
        String organization
) {}
