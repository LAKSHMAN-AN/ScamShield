package com.scamshield.entity;

public enum RiskLevel {
    LOW(0, 29, "LOW RISK"),
    MEDIUM(30, 59, "MEDIUM RISK"),
    HIGH(60, 79, "HIGH RISK"),
    CRITICAL(80, 100, "CRITICAL RISK");

    private final int minScore;
    private final int maxScore;
    private final String label;

    RiskLevel(int minScore, int maxScore, String label) {
        this.minScore = minScore;
        this.maxScore = maxScore;
        this.label = label;
    }

    public int getMinScore() {
        return minScore;
    }

    public int getMaxScore() {
        return maxScore;
    }

    public String getLabel() {
        return label;
    }

    public static RiskLevel fromScore(int score) {
        int clamped = Math.max(0, Math.min(100, score));
        if (clamped >= 80) return CRITICAL;
        if (clamped >= 60) return HIGH;
        if (clamped >= 30) return MEDIUM;
        return LOW;
    }
}
