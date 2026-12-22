package com.scamshield.service;

import com.scamshield.dto.scan.ScanSummaryDto;
import com.scamshield.entity.RiskLevel;
import com.scamshield.entity.Scan;
import com.scamshield.entity.ScanType;
import com.scamshield.repository.ScanReportRepository;
import com.scamshield.repository.ScanRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.*;

@Service
public class DashboardService {

    private final ScanRepository scanRepository;
    private final ScanReportRepository reportRepository;
    private final ScanService scanService;

    public DashboardService(ScanRepository scanRepository,
                            ScanReportRepository reportRepository,
                            ScanService scanService) {
        this.scanRepository = scanRepository;
        this.reportRepository = reportRepository;
        this.scanService = scanService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getUserDashboard(Long userId) {
        long totalScans = scanRepository.countByUserId(userId);
        long lowRiskCount = scanRepository.countByUserIdAndRiskLevel(userId, RiskLevel.LOW);
        long mediumRiskCount = scanRepository.countByUserIdAndRiskLevel(userId, RiskLevel.MEDIUM);
        long highRiskCount = scanRepository.countByUserIdAndRiskLevel(userId, RiskLevel.HIGH);
        long criticalCount = scanRepository.countByUserIdAndRiskLevel(userId, RiskLevel.CRITICAL);

        long safeUrls = scanRepository.countByUserIdAndScanTypeAndRiskLevelIn(userId, ScanType.URL, List.of(RiskLevel.LOW));
        long dangerousUrls = scanRepository.countByUserIdAndScanTypeAndRiskLevelIn(userId, ScanType.URL, List.of(RiskLevel.HIGH, RiskLevel.CRITICAL));
        long suspiciousUrls = scanRepository.countByUserIdAndScanTypeAndRiskLevelIn(userId, ScanType.URL, List.of(RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL));
        long suspiciousMessages = scanRepository.countByUserIdAndScanTypeAndRiskLevelIn(userId, ScanType.SMS, List.of(RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL))
                + scanRepository.countByUserIdAndScanTypeAndRiskLevelIn(userId, ScanType.EMAIL, List.of(RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL));
        long qrScans = scanRepository.countByUserIdAndScanType(userId, ScanType.QR);
        long reportsGenerated = reportRepository.countByUserId(userId);

        // Weekly scan analytics (last 7 days UTC) from actual DB records
        LocalDate today = LocalDate.now(ZoneOffset.UTC);
        LocalDate weekStart = today.minusDays(6);
        Instant since = weekStart.atStartOfDay().toInstant(ZoneOffset.UTC);
        List<Scan> weeklyScans = scanRepository.findByUserIdAndCreatedAtAfterOrderByCreatedAtAsc(userId, since);

        DateTimeFormatter labelFmt = DateTimeFormatter.ofPattern("MMM dd");
        Map<LocalDate, long[]> dayBuckets = new LinkedHashMap<>();
        for (int i = 0; i < 7; i++) {
            dayBuckets.put(weekStart.plusDays(i), new long[]{0L, 0L}); // [total, threats]
        }
        for (Scan s : weeklyScans) {
            LocalDate d = s.getCreatedAt().atZone(ZoneOffset.UTC).toLocalDate();
            long[] bucket = dayBuckets.get(d);
            if (bucket != null) {
                bucket[0]++;
                if (s.getRiskLevel() == RiskLevel.HIGH || s.getRiskLevel() == RiskLevel.CRITICAL) {
                    bucket[1]++;
                }
            }
        }
        List<String> weekLabels = new ArrayList<>();
        List<Long> weekTotalSeries = new ArrayList<>();
        List<Long> weekThreatSeries = new ArrayList<>();
        dayBuckets.forEach((d, vals) -> {
            weekLabels.add(d.format(labelFmt));
            weekTotalSeries.add(vals[0]);
            weekThreatSeries.add(vals[1]);
        });

        // Threat category distribution
        List<Map<String, Object>> categories = scanRepository.countCategoriesByUser(userId).stream()
                .limit(8)
                .map(row -> Map.<String, Object>of("category", String.valueOf(row[0]), "count", ((Number) row[1]).longValue()))
                .toList();

        // Scan type breakdown
        Map<String, Long> scanTypes = new LinkedHashMap<>();
        for (ScanType t : ScanType.values()) {
            scanTypes.put(t.name(), scanRepository.countByUserIdAndScanType(userId, t));
        }

        // Documented educational Personal Security Awareness Score (transparent formula, never claims real-world protection certainty)
        int distinctTypesUsed = (int) scanTypes.values().stream().filter(c -> c > 0).count();
        int habitPoints = (int) Math.min(40, totalScans * 4);              // Up to 40 pts for checking items before clicking
        int breadthPoints = distinctTypesUsed * 10;                        // Up to 40 pts for using URL/SMS/Email/QR scanners
        int reportPoints = (int) Math.min(20, reportsGenerated * 5);       // Up to 20 pts for documenting & saving reports
        int awarenessScore = Math.min(100, habitPoints + breadthPoints + reportPoints);

        Map<String, Object> awarenessBreakdown = new LinkedHashMap<>();
        awarenessBreakdown.put("score", awarenessScore);
        awarenessBreakdown.put("tier", awarenessScore >= 80 ? "Proactive Defender" : awarenessScore >= 50 ? "Security Aware" : "Getting Started");
        awarenessBreakdown.put("habitPoints", habitPoints);
        awarenessBreakdown.put("breadthPoints", breadthPoints);
        awarenessBreakdown.put("reportPoints", reportPoints);
        awarenessBreakdown.put("methodology", "Educational engagement metric only (0–100): +4 pts/scan (max 40), +10 pts per distinct scanner type used (max 40), +5 pts per PDF report saved (max 20). Does not measure actual device security.");

        List<ScanSummaryDto> recent = scanRepository.findTop10ByUserIdOrderByCreatedAtDesc(userId).stream()
                .map(scanService::toSummary)
                .toList();

        Map<String, Object> riskDistribution = new LinkedHashMap<>();
        riskDistribution.put("LOW", lowRiskCount);
        riskDistribution.put("MEDIUM", mediumRiskCount);
        riskDistribution.put("HIGH", highRiskCount);
        riskDistribution.put("CRITICAL", criticalCount);

        Map<String, Object> kpis = new LinkedHashMap<>();
        kpis.put("totalScans", totalScans);
        kpis.put("safeUrls", safeUrls);
        kpis.put("suspiciousUrls", suspiciousUrls);
        kpis.put("dangerousUrls", dangerousUrls);
        kpis.put("criticalThreats", criticalCount);
        kpis.put("highThreats", highRiskCount);
        kpis.put("suspiciousMessages", suspiciousMessages);
        kpis.put("qrScans", qrScans);
        kpis.put("reportsGenerated", reportsGenerated);

        Map<String, Object> weekly = new LinkedHashMap<>();
        weekly.put("labels", weekLabels);
        weekly.put("totals", weekTotalSeries);
        weekly.put("threats", weekThreatSeries);
        weekly.put("since", since.toString());
        weekly.put("recent7DayCount", scanRepository.findByUserIdAndCreatedAtAfterOrderByCreatedAtAsc(userId, Instant.now().minus(7, ChronoUnit.DAYS)).size());

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("kpis", kpis);
        out.put("riskDistribution", riskDistribution);
        out.put("categories", categories);
        out.put("scanTypes", scanTypes);
        out.put("weeklyAnalytics", weekly);
        out.put("securityAwareness", awarenessBreakdown);
        out.put("recentActivity", recent);
        return out;
    }
}
