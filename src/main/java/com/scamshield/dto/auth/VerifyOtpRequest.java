package com.scamshield.dto.auth;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;

public record VerifyOtpRequest(
        @NotBlank(message = "Email address is required")
        @Email(message = "Please enter a valid email address")
        String email,

        @NotBlank(message = "Please enter the 6-digit verification code")
        @Pattern(regexp = "^\\d{6}$", message = "OTP must be exactly 6 digits")
        String otp
) {}
