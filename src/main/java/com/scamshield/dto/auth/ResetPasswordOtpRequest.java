package com.scamshield.dto.auth;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record ResetPasswordOtpRequest(
        @NotBlank(message = "Please enter your email address")
        @Email(message = "Please enter a valid email address")
        @Size(max = 180)
        String email,

        @NotBlank(message = "Please enter the 6-digit OTP")
        @Pattern(regexp = "^\\d{6}$", message = "OTP must be exactly 6 digits")
        String otp,

        @NotBlank(message = "Please enter a new password")
        @Size(min = 8, max = 72, message = "New password must be at least 8 characters")
        String newPassword
) {}
