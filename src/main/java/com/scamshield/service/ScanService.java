package com.scamshield.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.scamshield.dto.common.PageResponse;
import com.scamshield.dto.scan.*;
import com.scamshield.entity.*;
import com.scamshield.exception.ApiException;
import com.scamshield.repository.ScanRepository;
import com.scamshield.repository.UserRepository;
import com.scamshield.util.UrlSanitizer;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;

import java.time.Instant;
import java.util.*;

@Service
public class ScanService {

    public static final String SCORE_DISCLAIMER =
            "Risk scores (0–100) are explainable heuristic assessments based on structural, pattern, and keyword rules (plus optional external API verdicts when configured). They are NOT statistically validated probabilities and cannot guarantee 100% safety.";

    private final ScanRepository scanRepository;
    private final UserRepository userRepository;
    private final UrlAnalysisService urlAnalysisService;
    private final SmsAnalysisService smsAnalysisService;
    private final EmailAnalysisService emailAnalysisService;
    private final QrScanService qrScanService;
    private final ThreatExplainerService explainerService;
    private final AuditLogService auditLogService;
    private final ObjectMapper objectMapper;

    public ScanService(ScanRepository scanRepository,
                       UserRepository userRepository,
                       UrlAnalysisService urlAnalysisService,
                       SmsAnalysisService smsAnalysisService,
                       EmailAnalysisService emailAnalysisService,
                       QrScanService qrScanService,
                       ThreatExplainerService explainerService,
                       AuditLogService auditLogService,
                       ObjectMapper objectMapper) {
        this.scanRepository = scanRepository;
        this.userRepository = userRepository;
        this.urlAnalysisService = urlAnalysisService;
        this.smsAnalysisService = smsAnalysisService;
        this.emailAnalysisService = emailAnalysisService;
        this.qrScanService = qrScanService;
        this.explainerService = explainerService;
        this.auditLogService = auditLogService;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public ScanResponse scanUrl(Long userId, String userEmail, UrlScanRequest req, String clientIp) {
        User user = getUser(userId);
        UrlAnalysisService.AnalysisResult res = urlAnalysisService.analyze(req.url());
        ExplainerDto explainer = explainerService.buildExplainer(
                ScanType.URL, res.riskLevel(), res.threatCategory(), res.indicators(), res.domain());

        Scan scan = baseScan(user, ScanType.URL, res.normalizedUrl(), res.domain(), null,
                res.riskScore(), res.riskLevel(), res.threatCategory(),
                res.externalIntelStatus(), res.externalIntelSummary(),
                res.summaryExplanation(), explainer, res.indicators(), res.metadata());
        scan.setDetectionSource("UNAVAILABLE".equals(res.externalIntelStatus())
                ? "LOCAL_HEURISTIC_ENGINE" : "HYBRID_LOCAL_AND_EXTERNAL_INTEL");

        Scan saved = scanRepository.save(scan);
        auditLogService.log(userId, userEmail, "SCAN_URL", "SCAN", saved.getScanReference(),
                clientIp, "SUCCESS", "URL scanned (" + res.riskLevel().name() + ", score " + res.riskScore() + ").");
        return toResponse(saved);
    }

    @Transactional
    public ScanResponse scanSms(Long userId, String userEmail, SmsScanRequest req, String clientIp) {
        User user = getUser(userId);
        SmsAnalysisService.SmsAnalysisResult res = smsAnalysisService.analyze(req.message(), req.sender());
        ExplainerDto explainer = explainerService.buildExplainer(
                ScanType.SMS, res.riskLevel(), res.threatCategory(), res.indicators(), res.extractedDomain());

        Scan scan = baseScan(user, ScanType.SMS, req.message().trim(), res.extractedDomain(), null,
                res.riskScore(), res.riskLevel(), res.threatCategory(),
                "UNAVAILABLE", "External URL reputation lookup is used for direct URL/QR scans.",
                res.summaryExplanation(), explainer, res.indicators(), res.metadata());

        Scan saved = scanRepository.save(scan);
        auditLogService.log(userId, userEmail, "SCAN_SMS", "SCAN", saved.getScanReference(),
                clientIp, "SUCCESS", "SMS scanned (" + res.riskLevel().name() + ", score " + res.riskScore() + ").");
        return toResponse(saved);
    }

    @Transactional
    public ScanResponse scanEmail(Long userId, String userEmail, EmailScanRequest req, String clientIp) {
        User user = getUser(userId);
        EmailAnalysisService.EmailAnalysisResult res = emailAnalysisService.analyze(
                req.sender(), req.subject(), req.body(), req.mentionedAttachments());
        ExplainerDto explainer = explainerService.buildExplainer(
                ScanType.EMAIL, res.riskLevel(), res.threatCategory(), res.indicators(), res.extractedDomain());

        String targetLabel = (req.subject() != null && !req.subject().isBlank())
                ? req.subject().trim() + " — " + req.body().trim()
                : req.body().trim();

        Scan scan = baseScan(user, ScanType.EMAIL, targetLabel, res.extractedDomain(), null,
                res.riskScore(), res.riskLevel(), res.threatCategory(),
                "UNAVAILABLE", "Email content analyzed by local explainable phishing engine.",
                res.summaryExplanation(), explainer, res.indicators(), res.metadata());

        Scan saved = scanRepository.save(scan);
        auditLogService.log(userId, userEmail, "SCAN_EMAIL", "SCAN", saved.getScanReference(),
                clientIp, "SUCCESS", "Email scanned (" + res.riskLevel().name() + ", score " + res.riskScore() + ").");
        return toResponse(saved);
    }

    @Transactional
    public ScanResponse scanQr(Long userId, String userEmail, MultipartFile file, String clientIp) {
        User user = getUser(userId);
        QrScanService.QrAnalysisResult res = qrScanService.decodeAndAnalyze(file);
        ExplainerDto explainer = explainerService.buildExplainer(
                ScanType.QR, res.riskLevel(), res.threatCategory(), res.indicators(), res.extractedDomain());

        Scan scan = baseScan(user, ScanType.QR, res.extractedPayload(), res.extractedDomain(), res.extractedPayload(),
                res.riskScore(), res.riskLevel(), res.threatCategory(),
                res.externalIntelStatus(), res.externalIntelSummary(),
                res.summaryExplanation(), explainer, res.indicators(), res.metadata());
        scan.setDetectionSource("UNAVAILABLE".equals(res.externalIntelStatus())
                ? "ZXING_OFFLINE_AND_LOCAL_HEURISTIC" : "ZXING_HYBRID_INTEL");

        Scan saved = scanRepository.save(scan);
        auditLogService.log(userId, userEmail, "SCAN_QR", "SCAN", saved.getScanReference(),
                clientIp, "SUCCESS", "QR code scanned (" + res.payloadType() + ", " + res.riskLevel().name() + ").");
        return toResponse(saved);
    }

    @Transactional(readOnly = true)
    public PageResponse<ScanSummaryDto> getHistory(Long userId, String q, ScanType type, RiskLevel riskLevel,
                                                   Instant fromDate, Instant toDate, int page, int size) {
        int safePage = Math.max(0, page);
        int safeSize = Math.max(1, Math.min(50, size));
        Pageable pageable = PageRequest.of(safePage, safeSize);
        Page<Scan> result = scanRepository.searchUserScans(
                userId, (q == null ? "" : q.trim()), type, riskLevel, fromDate, toDate, pageable);
        List<ScanSummaryDto> items = result.getContent().stream().map(this::toSummary).toList();
        return new PageResponse<>(items, result.getNumber(), result.getSize(),
                result.getTotalElements(), result.getTotalPages(), result.hasNext(), result.hasPrevious());
    }

    @Transactional(readOnly = true)
    public ScanResponse getScanDetail(Long userId, boolean isAdmin, Long scanId) {
        Scan scan = isAdmin
                ? scanRepository.findById(scanId).orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "SCAN_NOT_FOUND", "Scan record not found."))
                : scanRepository.findByIdAndUserId(scanId, userId).orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "SCAN_NOT_FOUND", "Scan record not found."));
        return toResponse(scan);
    }

    @Transactional
    public void deleteScan(Long userId, String userEmail, boolean isAdmin, Long scanId, String clientIp) {
        Scan scan = isAdmin
                ? scanRepository.findById(scanId).orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "SCAN_NOT_FOUND", "Scan record not found."))
                : scanRepository.findByIdAndUserId(scanId, userId).orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "SCAN_NOT_FOUND", "Scan record not found."));
        String ref = scan.getScanReference();
        scanRepository.delete(scan);
        auditLogService.log(userId, userEmail, "SCAN_DELETE", "SCAN", ref,
                clientIp, "SUCCESS", "Deleted scan history record " + ref + ".");
    }

    private Scan baseScan(User user, ScanType type, String content, String domain, String payload,
                          int score, RiskLevel riskLevel, String category,
                          String intelStatus, String intelSummary, String summary,
                          ExplainerDto explainer, List<ThreatIndicatorDto> indicators,
                          Map<String, Object> metadata) {
        Scan scan = new Scan();
        scan.setScanReference("SCN-" + UUID.randomUUID().toString().substring(0, 8).toUpperCase());
        scan.setUser(user);
        scan.setScanType(type);
        scan.setTargetPreview(UrlSanitizer.preview(content, 220));
        scan.setTargetContent(content.length() > 12000 ? content.substring(0, 12000) : content);
        scan.setExtractedDomain(domain == null || domain.isBlank() ? null : UrlSanitizer.preview(domain, 250));
        scan.setExtractedPayload(payload);
        scan.setRiskScore(score);
        scan.setRiskLevel(riskLevel);
        scan.setThreatCategory(UrlSanitizer.preview(category, 78));
        scan.setExternalIntelStatus(intelStatus);
        scan.setExternalIntelSummary(intelSummary);
        scan.setSummaryExplanation(summary);
        scan.setWhyWhatDetected(explainer.whatDetected());
        scan.setWhyIsDangerous(explainer.whyDangerous());
        scan.setWhyUserAffected(explainer.howUserAffected());
        scan.setWhyWhatToDo(explainer.whatToDo());
        scan.setWhyHowToAvoid(explainer.howToAvoid());
        scan.setRecommendedAction(explainerService.recommendedActionFor(riskLevel));
        try {
            scan.setMetadataJson(objectMapper.writeValueAsString(metadata));
        } catch (Exception ignored) {
            scan.setMetadataJson("{}");
        }

        for (ThreatIndicatorDto dto : indicators) {
            scan.addIndicator(new ThreatIndicator(
                    dto.ruleCode(), dto.title(), dto.severity(),
                    dto.scoreImpact(), UrlSanitizer.preview(dto.matchedValue(), 480),
                    dto.explanation(), dto.category()
            ));
        }
        return scan;
    }

    public ScanResponse toResponse(Scan s) {
        List<ThreatIndicatorDto> inds = s.getIndicators().stream()
                .sorted(Comparator.comparingInt(ThreatIndicator::getScoreImpact).reversed())
                .map(i -> new ThreatIndicatorDto(
                        i.getRuleCode(), i.getTitle(), i.getSeverity(),
                        i.getScoreImpact(), i.getMatchedValue(), i.getExplanation(), i.getCategory()
                ))
                .toList();

        Map<String, Object> metadata = Map.of();
        if (s.getMetadataJson() != null && !s.getMetadataJson().isBlank()) {
            try {
                //noinspection unchecked
                metadata = objectMapper.readValue(s.getMetadataJson(), Map.class);
            } catch (Exception ignored) {
                metadata = Map.of();
            }
        }

        return new ScanResponse(
                s.getId(), s.getScanReference(), s.getScanType().name(),
                s.getTargetPreview(), s.getTargetContent(), s.getExtractedDomain(), s.getExtractedPayload(),
                s.getRiskScore(), s.getRiskLevel().name(), s.getRiskLevel().getLabel(),
                s.getThreatCategory(), s.getDetectionSource(),
                s.getExternalIntelStatus(), s.getExternalIntelSummary(),
                s.getSummaryExplanation(),
                new ExplainerDto(
                        s.getWhyWhatDetected(), s.getWhyIsDangerous(),
                        s.getWhyUserAffected(), s.getWhyWhatToDo(), s.getWhyHowToAvoid()
                ),
                s.getRecommendedAction(), SCORE_DISCLAIMER, inds, metadata, s.getCreatedAt()
        );
    }

    public ScanSummaryDto toSummary(Scan s) {
        return new ScanSummaryDto(
                s.getId(), s.getScanReference(), s.getScanType().name(),
                s.getTargetPreview(), s.getExtractedDomain(),
                s.getRiskScore(), s.getRiskLevel().name(), s.getThreatCategory(),
                s.getIndicators() == null ? 0 : s.getIndicators().size(),
                s.getCreatedAt()
        );
    }

    private User getUser(Long userId) {
        return userRepository.findById(userId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "USER_NOT_FOUND", "User not found."));
    }
}
