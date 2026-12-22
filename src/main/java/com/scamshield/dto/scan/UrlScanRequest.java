package com.scamshield.dto.scan;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record UrlScanRequest(
        @NotBlank(message = "Please enter a URL to analyze")
        @Size(max = 2048, message = "URL is too long (maximum 2048 characters)")
        String url
) {}
