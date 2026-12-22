package com.scamshield.dto.scan;

import java.time.Instant;

public record ScanSummaryDto(
        Long id,
        String scanReference,
        String scanType,
        String targetPreview,
        String extractedDomain,
        int riskScore,
        String riskLevel,
        String threatCategory,
        int indicatorCount,
        Instant createdAt
) {}
