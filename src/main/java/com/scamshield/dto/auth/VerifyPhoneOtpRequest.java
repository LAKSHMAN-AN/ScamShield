package com.scamshield.dto.auth;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record VerifyPhoneOtpRequest(
        @NotBlank(message = "Mobile number is required")
        @Size(min = 8, max = 20)
        String phoneNumber,

        @NotBlank(message = "Please enter the 6-digit SMS OTP")
        @Pattern(regexp = "^\\d{6}$", message = "OTP must be exactly 6 digits")
        String otp
) {}
