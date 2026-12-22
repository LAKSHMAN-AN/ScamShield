package com.scamshield.dto.scan;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record EmailScanRequest(
        @Size(max = 200, message = "Sender field is too long")
        String sender,

        @Size(max = 300, message = "Subject field is too long")
        String subject,

        @NotBlank(message = "Please paste the email body content to analyze")
        @Size(max = 12000, message = "Email content exceeds the maximum length of 12,000 characters")
        String body,

        @Size(max = 1000, message = "Attachments list is too long")
        String mentionedAttachments
) {}
