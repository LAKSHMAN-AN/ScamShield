package com.scamshield.dto.scan;

import java.time.Instant;
import java.util.List;
import java.util.Map;

public record ScanResponse(
        Long id,
        String scanReference,
        String scanType,
        String targetPreview,
        String targetContent,
        String extractedDomain,
        String extractedPayload,
        int riskScore,
        String riskLevel,
        String riskLabel,
        String threatCategory,
        String detectionSource,
        String externalIntelStatus,
        String externalIntelSummary,
        String summaryExplanation,
        ExplainerDto explainer,
        String recommendedAction,
        String scoreDisclaimer,
        List<ThreatIndicatorDto> indicators,
        Map<String, Object> metadata,
        Instant createdAt
) {}
