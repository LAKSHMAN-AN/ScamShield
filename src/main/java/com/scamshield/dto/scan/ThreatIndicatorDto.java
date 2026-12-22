package com.scamshield.dto.scan;

public record ThreatIndicatorDto(
        String ruleCode,
        String title,
        String severity,
        int scoreImpact,
        String matchedValue,
        String explanation,
        String category
) {}
