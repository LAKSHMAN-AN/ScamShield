package com.scamshield.service;

import com.scamshield.entity.RiskLevel;
import com.scamshield.entity.Scan;
import com.scamshield.repository.ScanRepository;
import com.scamshield.repository.ThreatIndicatorRepository;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.*;

@Service
public class ThreatIntelService {

    private final ScanRepository scanRepository;
    private final ThreatIndicatorRepository indicatorRepository;
    private final ExternalThreatIntelService externalIntelService;

    public ThreatIntelService(ScanRepository scanRepository,
                              ThreatIndicatorRepository indicatorRepository,
                              ExternalThreatIntelService externalIntelService) {
        this.scanRepository = scanRepository;
        this.indicatorRepository = indicatorRepository;
        this.externalIntelService = externalIntelService;
    }

    public Map<String, Object> getExternalStatus() {
        return externalIntelService.getConfigurationStatus();
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getThreatIntelOverview() {
        long totalScans = scanRepository.count();
        long critical = scanRepository.countByRiskLevel(RiskLevel.CRITICAL);
        long high = scanRepository.countByRiskLevel(RiskLevel.HIGH);
        long medium = scanRepository.countByRiskLevel(RiskLevel.MEDIUM);
        long low = scanRepository.countByRiskLevel(RiskLevel.LOW);

        List<Map<String, Object>> categories = scanRepository.countAllCategories().stream()
                .limit(10)
                .map(r -> Map.<String, Object>of("category", String.valueOf(r[0]), "count", ((Number) r[1]).longValue()))
                .toList();

        List<Map<String, Object>> topDomains = scanRepository.topDomains(PageRequest.of(0, 12)).stream()
                .map(r -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("domain", String.valueOf(r[0]));
                    m.put("scanCount", ((Number) r[1]).longValue());
                    m.put("avgRiskScore", Math.round(((Number) r[2]).doubleValue()));
                    m.put("maxRiskScore", ((Number) r[3]).intValue());
                    return m;
                }).toList();

        List<Map<String, Object>> topRules = indicatorRepository.findTopTriggeredRules(PageRequest.of(0, 10)).stream()
                .map(r -> Map.<String, Object>of(
                        "ruleCode", String.valueOf(r[0]),
                        "title", String.valueOf(r[1]),
                        "category", String.valueOf(r[2]),
                        "hits", ((Number) r[3]).longValue()
                )).toList();

        // 14-day threat trend from real DB records
        LocalDate today = LocalDate.now(ZoneOffset.UTC);
        LocalDate start = today.minusDays(13);
        Instant since = start.atStartOfDay().toInstant(ZoneOffset.UTC);
        List<Scan> recentScans = scanRepository.findByCreatedAtAfterOrderByCreatedAtAsc(since);

        DateTimeFormatter fmt = DateTimeFormatter.ofPattern("MMM dd");
        Map<LocalDate, long[]> dayMap = new LinkedHashMap<>();
        for (int i = 0; i < 14; i++) {
            dayMap.put(start.plusDays(i), new long[]{0L, 0L});
        }
        for (Scan s : recentScans) {
            LocalDate d = s.getCreatedAt().atZone(ZoneOffset.UTC).toLocalDate();
            long[] bucket = dayMap.get(d);
            if (bucket != null) {
                bucket[0]++;
                if (s.getRiskLevel() == RiskLevel.HIGH || s.getRiskLevel() == RiskLevel.CRITICAL) bucket[1]++;
            }
        }
        List<String> trendLabels = new ArrayList<>();
        List<Long> trendTotals = new ArrayList<>();
        List<Long> trendHighRisk = new ArrayList<>();
        dayMap.forEach((d, v) -> {
            trendLabels.add(d.format(fmt));
            trendTotals.add(v[0]);
            trendHighRisk.add(v[1]);
        });

        List<Map<String, Object>> recentHighRisk = scanRepository.findRecentHighRiskScans(PageRequest.of(0, 10)).stream()
                .map(s -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("scanReference", s.getScanReference());
                    m.put("scanType", s.getScanType().name());
                    m.put("domain", s.getExtractedDomain() == null ? "—" : s.getExtractedDomain());
                    m.put("riskScore", s.getRiskScore());
                    m.put("riskLevel", s.getRiskLevel().name());
                    m.put("category", s.getThreatCategory());
                    m.put("createdAt", s.getCreatedAt());
                    return m;
                }).toList();

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("stats", Map.of(
                "totalScans", totalScans,
                "critical", critical,
                "high", high,
                "medium", medium,
                "low", low,
                "threatRatePercent", totalScans == 0 ? 0 : Math.round(((critical + high) * 100.0) / totalScans)
        ));
        out.put("externalProviders", externalIntelService.getConfigurationStatus());
        out.put("categories", categories);
        out.put("topDomains", topDomains);
        out.put("topTriggeredRules", topRules);
        out.put("recentHighRisk", recentHighRisk);
        out.put("trends", Map.of("labels", trendLabels, "totals", trendTotals, "highRisk", trendHighRisk));
        out.put("dataSourceNotice", "All analytics below come strictly from actual SCAMSHIELD local database scan records. External live threat feeds are shown only when valid API keys are configured.");
        return out;
    }
}
