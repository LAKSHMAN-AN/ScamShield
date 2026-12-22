package com.scamshield.dto.scan;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record SmsScanRequest(
        @NotBlank(message = "Please paste the SMS message text to analyze")
        @Size(max = 4000, message = "Message exceeds the maximum length of 4000 characters")
        String message,

        @Size(max = 120, message = "Sender ID is too long")
        String sender
) {}
