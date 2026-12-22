package com.scamshield.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

@Entity
@Table(name = "scans")
public class Scan {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "scan_reference", nullable = false, unique = true, length = 32)
    private String scanReference;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    @Enumerated(EnumType.STRING)
    @Column(name = "scan_type", nullable = false, length = 20)
    private ScanType scanType;

    @Column(name = "target_preview", nullable = false, length = 512)
    private String targetPreview;

    @Column(name = "target_content", nullable = false, columnDefinition = "TEXT")
    private String targetContent;

    @Column(name = "extracted_domain", length = 255)
    private String extractedDomain;

    @Column(name = "extracted_payload", columnDefinition = "TEXT")
    private String extractedPayload;

    @Column(name = "risk_score", nullable = false)
    private int riskScore;

    @Enumerated(EnumType.STRING)
    @Column(name = "risk_level", nullable = false, length = 20)
    private RiskLevel riskLevel;

    @Column(name = "threat_category", nullable = false, length = 80)
    private String threatCategory;

    @Column(name = "detection_source", nullable = false, length = 120)
    private String detectionSource = "LOCAL_HEURISTIC_ENGINE";

    @Column(name = "external_intel_status", nullable = false, length = 80)
    private String externalIntelStatus = "UNAVAILABLE";

    @Column(name = "external_intel_summary", columnDefinition = "TEXT")
    private String externalIntelSummary;

    @Column(name = "summary_explanation", nullable = false, columnDefinition = "TEXT")
    private String summaryExplanation;

    @Column(name = "why_what_detected", nullable = false, columnDefinition = "TEXT")
    private String whyWhatDetected;

    @Column(name = "why_is_dangerous", nullable = false, columnDefinition = "TEXT")
    private String whyIsDangerous;

    @Column(name = "why_user_affected", nullable = false, columnDefinition = "TEXT")
    private String whyUserAffected;

    @Column(name = "why_what_to_do", nullable = false, columnDefinition = "TEXT")
    private String whyWhatToDo;

    @Column(name = "why_how_to_avoid", nullable = false, columnDefinition = "TEXT")
    private String whyHowToAvoid;

    @Column(name = "recommended_action", nullable = false, columnDefinition = "TEXT")
    private String recommendedAction;

    @Column(name = "metadata_json", columnDefinition = "TEXT")
    private String metadataJson;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @OneToMany(mappedBy = "scan", cascade = CascadeType.ALL, orphanRemoval = true, fetch = FetchType.LAZY)
    private List<ThreatIndicator> indicators = new ArrayList<>();

    @PrePersist
    protected void onCreate() {
        if (this.createdAt == null) {
            this.createdAt = Instant.now();
        }
    }

    public void addIndicator(ThreatIndicator indicator) {
        indicator.setScan(this);
        this.indicators.add(indicator);
    }

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public String getScanReference() { return scanReference; }
    public void setScanReference(String scanReference) { this.scanReference = scanReference; }
    public User getUser() { return user; }
    public void setUser(User user) { this.user = user; }
    public ScanType getScanType() { return scanType; }
    public void setScanType(ScanType scanType) { this.scanType = scanType; }
    public String getTargetPreview() { return targetPreview; }
    public void setTargetPreview(String targetPreview) { this.targetPreview = targetPreview; }
    public String getTargetContent() { return targetContent; }
    public void setTargetContent(String targetContent) { this.targetContent = targetContent; }
    public String getExtractedDomain() { return extractedDomain; }
    public void setExtractedDomain(String extractedDomain) { this.extractedDomain = extractedDomain; }
    public String getExtractedPayload() { return extractedPayload; }
    public void setExtractedPayload(String extractedPayload) { this.extractedPayload = extractedPayload; }
    public int getRiskScore() { return riskScore; }
    public void setRiskScore(int riskScore) { this.riskScore = riskScore; }
    public RiskLevel getRiskLevel() { return riskLevel; }
    public void setRiskLevel(RiskLevel riskLevel) { this.riskLevel = riskLevel; }
    public String getThreatCategory() { return threatCategory; }
    public void setThreatCategory(String threatCategory) { this.threatCategory = threatCategory; }
    public String getDetectionSource() { return detectionSource; }
    public void setDetectionSource(String detectionSource) { this.detectionSource = detectionSource; }
    public String getExternalIntelStatus() { return externalIntelStatus; }
    public void setExternalIntelStatus(String externalIntelStatus) { this.externalIntelStatus = externalIntelStatus; }
    public String getExternalIntelSummary() { return externalIntelSummary; }
    public void setExternalIntelSummary(String externalIntelSummary) { this.externalIntelSummary = externalIntelSummary; }
    public String getSummaryExplanation() { return summaryExplanation; }
    public void setSummaryExplanation(String summaryExplanation) { this.summaryExplanation = summaryExplanation; }
    public String getWhyWhatDetected() { return whyWhatDetected; }
    public void setWhyWhatDetected(String whyWhatDetected) { this.whyWhatDetected = whyWhatDetected; }
    public String getWhyIsDangerous() { return whyIsDangerous; }
    public void setWhyIsDangerous(String whyIsDangerous) { this.whyIsDangerous = whyIsDangerous; }
    public String getWhyUserAffected() { return whyUserAffected; }
    public void setWhyUserAffected(String whyUserAffected) { this.whyUserAffected = whyUserAffected; }
    public String getWhyWhatToDo() { return whyWhatToDo; }
    public void setWhyWhatToDo(String whyWhatToDo) { this.whyWhatToDo = whyWhatToDo; }
    public String getWhyHowToAvoid() { return whyHowToAvoid; }
    public void setWhyHowToAvoid(String whyHowToAvoid) { this.whyHowToAvoid = whyHowToAvoid; }
    public String getRecommendedAction() { return recommendedAction; }
    public void setRecommendedAction(String recommendedAction) { this.recommendedAction = recommendedAction; }
    public String getMetadataJson() { return metadataJson; }
    public void setMetadataJson(String metadataJson) { this.metadataJson = metadataJson; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public List<ThreatIndicator> getIndicators() { return indicators; }
    public void setIndicators(List<ThreatIndicator> indicators) { this.indicators = indicators; }
}
