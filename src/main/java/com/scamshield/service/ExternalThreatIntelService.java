package com.scamshield.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.scamshield.config.AppProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.*;

@Service
public class ExternalThreatIntelService {

    private static final Logger log = LoggerFactory.getLogger(ExternalThreatIntelService.class);

    public record ReputationResult(
            String status,          // UNAVAILABLE | CLEAN | SUSPICIOUS | MALICIOUS | ERROR
            String summary,
            int scoreAdjustment,
            boolean anyProviderConfigured
    ) {}

    private final AppProperties appProperties;
    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;

    public ExternalThreatIntelService(AppProperties appProperties, ObjectMapper objectMapper) {
        this.appProperties = appProperties;
        this.objectMapper = objectMapper;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(Math.max(1500, appProperties.getIntel().getTimeoutMs())))
                .build();
    }

    public Map<String, Object> getConfigurationStatus() {
        boolean vtConfigured = isConfigured(appProperties.getIntel().getVirustotalApiKey());
        boolean gsbConfigured = isConfigured(appProperties.getIntel().getGoogleSafeBrowsingApiKey());

        List<Map<String, Object>> providers = List.of(
                Map.of(
                        "name", "VirusTotal URL Intelligence",
                        "envVar", "VIRUSTOTAL_API_KEY",
                        "configured", vtConfigured,
                        "status", vtConfigured ? "CONFIGURED" : "NOT_CONFIGURED",
                        "note", vtConfigured
                                ? "API key detected; URL reputation queries enabled safely via VirusTotal v3 API."
                                : "API key not set. External lookups unavailable; local heuristic engine active."
                ),
                Map.of(
                        "name", "Google Safe Browsing v4",
                        "envVar", "GOOGLE_SAFE_BROWSING_API_KEY",
                        "configured", gsbConfigured,
                        "status", gsbConfigured ? "CONFIGURED" : "NOT_CONFIGURED",
                        "note", gsbConfigured
                                ? "API key detected; threat-list checks enabled safely via Safe Browsing v4 API."
                                : "API key not set. External lookups unavailable; local heuristic engine active."
                )
        );

        Map<String, Object> status = new LinkedHashMap<>();
        status.put("externalIntelAvailable", vtConfigured || gsbConfigured);
        status.put("mode", (vtConfigured || gsbConfigured) ? "HYBRID_LOCAL_PLUS_EXTERNAL" : "LOCAL_HEURISTIC_ONLY");
        status.put("disclaimer", "SCAMSHIELD never fabricates live threat intelligence. External provider scores appear only when valid API keys are configured in environment variables.");
        status.put("providers", providers);
        return status;
    }

    public ReputationResult lookupUrlReputation(String url) {
        boolean vt = isConfigured(appProperties.getIntel().getVirustotalApiKey());
        boolean gsb = isConfigured(appProperties.getIntel().getGoogleSafeBrowsingApiKey());

        if (!vt && !gsb) {
            return new ReputationResult(
                    "UNAVAILABLE",
                    "External reputation APIs are not configured (missing VIRUSTOTAL_API_KEY / GOOGLE_SAFE_BROWSING_API_KEY). Analysis performed by the local explainable detection engine only.",
                    0,
                    false
            );
        }

        List<String> notes = new ArrayList<>();
        int maxAdjustment = 0;
        String finalStatus = "CLEAN";

        if (gsb) {
            try {
                ReputationResult r = checkGoogleSafeBrowsing(url);
                notes.add(r.summary());
                maxAdjustment = Math.max(maxAdjustment, r.scoreAdjustment());
                if ("MALICIOUS".equals(r.status())) finalStatus = "MALICIOUS";
                else if ("SUSPICIOUS".equals(r.status()) && !"MALICIOUS".equals(finalStatus)) finalStatus = "SUSPICIOUS";
            } catch (Exception ex) {
                log.warn("Google Safe Browsing lookup failed safely: {}", ex.getMessage());
                notes.add("Google Safe Browsing lookup failed (network or API error).");
                if ("CLEAN".equals(finalStatus)) finalStatus = "ERROR";
            }
        }

        if (vt) {
            try {
                ReputationResult r = checkVirusTotal(url);
                notes.add(r.summary());
                maxAdjustment = Math.max(maxAdjustment, r.scoreAdjustment());
                if ("MALICIOUS".equals(r.status())) finalStatus = "MALICIOUS";
                else if ("SUSPICIOUS".equals(r.status()) && !"MALICIOUS".equals(finalStatus)) finalStatus = "SUSPICIOUS";
            } catch (Exception ex) {
                log.warn("VirusTotal lookup failed safely: {}", ex.getMessage());
                notes.add("VirusTotal lookup failed (network or API error).");
                if ("CLEAN".equals(finalStatus)) finalStatus = "ERROR";
            }
        }

        return new ReputationResult(finalStatus, String.join(" ", notes), maxAdjustment, true);
    }

    private ReputationResult checkGoogleSafeBrowsing(String url) throws Exception {
        String apiKey = appProperties.getIntel().getGoogleSafeBrowsingApiKey().trim();
        String endpoint = "https://safebrowsing.googleapis.com/v4/threatMatches:find?key=" + apiKey;

        Map<String, Object> body = Map.of(
                "client", Map.of("clientId", "scamshield", "clientVersion", appProperties.getVersion()),
                "threatInfo", Map.of(
                        "threatTypes", List.of("MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"),
                        "platformTypes", List.of("ANY_PLATFORM"),
                        "threatEntryTypes", List.of("URL"),
                        "threatEntries", List.of(Map.of("url", url))
                )
        );
        String json = objectMapper.writeValueAsString(body);
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(endpoint))
                .timeout(Duration.ofMillis(appProperties.getIntel().getTimeoutMs()))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8))
                .build();
        HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() != 200) {
            return new ReputationResult("ERROR", "Google Safe Browsing returned HTTP " + resp.statusCode() + ".", 0, true);
        }
        JsonNode root = objectMapper.readTree(resp.body());
        JsonNode matches = root.get("matches");
        if (matches != null && matches.isArray() && !matches.isEmpty()) {
            String threatType = matches.get(0).path("threatType").asText("THREAT");
            return new ReputationResult("MALICIOUS",
                    "Google Safe Browsing flagged this URL (" + threatType + ").", 45, true);
        }
        return new ReputationResult("CLEAN", "Google Safe Browsing reported no known matches.", 0, true);
    }

    private ReputationResult checkVirusTotal(String url) throws Exception {
        String apiKey = appProperties.getIntel().getVirustotalApiKey().trim();
        String urlId = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(url.getBytes(StandardCharsets.UTF_8));
        String endpoint = "https://www.virustotal.com/api/v3/urls/" + urlId;

        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(endpoint))
                .timeout(Duration.ofMillis(appProperties.getIntel().getTimeoutMs()))
                .header("x-apikey", apiKey)
                .GET()
                .build();
        HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() == 404) {
            return new ReputationResult("CLEAN", "VirusTotal has no prior cached report for this URL.", 0, true);
        }
        if (resp.statusCode() != 200) {
            return new ReputationResult("ERROR", "VirusTotal returned HTTP " + resp.statusCode() + ".", 0, true);
        }
        JsonNode stats = objectMapper.readTree(resp.body())
                .path("data").path("attributes").path("last_analysis_stats");
        int malicious = stats.path("malicious").asInt(0);
        int suspicious = stats.path("suspicious").asInt(0);
        if (malicious >= 2) {
            return new ReputationResult("MALICIOUS",
                    "VirusTotal flagged this URL: " + malicious + " malicious, " + suspicious + " suspicious vendor verdicts.", 45, true);
        }
        if (malicious == 1 || suspicious >= 2) {
            return new ReputationResult("SUSPICIOUS",
                    "VirusTotal reported caution: " + malicious + " malicious, " + suspicious + " suspicious verdicts.", 25, true);
        }
        return new ReputationResult("CLEAN", "VirusTotal cached report shows 0 malicious verdicts.", 0, true);
    }

    private boolean isConfigured(String key) {
        return key != null && !key.isBlank() && !key.contains("CHANGE_ME");
    }
}
