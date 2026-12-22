package com.scamshield.service;

import com.scamshield.dto.scan.ThreatIndicatorDto;
import com.scamshield.entity.RiskLevel;
import com.scamshield.exception.ApiException;
import com.scamshield.util.UrlSanitizer;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class UrlAnalysisService {

    public record AnalysisResult(
            String normalizedUrl,
            String domain,
            int riskScore,
            RiskLevel riskLevel,
            String threatCategory,
            String externalIntelStatus,
            String externalIntelSummary,
            String summaryExplanation,
            List<ThreatIndicatorDto> indicators,
            Map<String, Object> metadata
    ) {}

    private static final Set<String> URL_SHORTENERS = Set.of(
            "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
            "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "lnkd.in",
            "surl.li", "v.gd", "clck.ru", "bit.do", "shorte.st", "t.ly", "x.co"
    );

    private static final Set<String> HIGH_RISK_TLDS = Set.of(
            "xyz", "top", "click", "gq", "tk", "ml", "ga", "cf", "buzz", "rest",
            "icu", "cam", "monster", "quest", "sbs", "cyou", "zip", "mov", "support",
            "work", "shop", "country", "stream", "download", "kim", "xin", "fit"
    );

    private static final Set<String> BRAND_KEYWORDS = Set.of(
            "paypal", "apple", "google", "microsoft", "amazon", "netflix", "instagram",
            "facebook", "whatsapp", "telegram", "hdfc", "icici", "sbi", "axis", "kotak",
            "paytm", "phonepe", "gpay", "upi", "binance", "coinbase", "metamask",
            "chase", "citibank", "wellsfargo", "bankofamerica", "dhl", "fedex", "linkedin", "adobe"
    );

    private static final Set<String> SUSPICIOUS_OFFICIAL_DOMAINS = Set.of(
            "paypal.com", "apple.com", "google.com", "microsoft.com", "amazon.com", "amazon.in",
            "netflix.com", "instagram.com", "facebook.com", "whatsapp.com", "telegram.org",
            "hdfcbank.com", "icicibank.com", "sbi.co.in", "onlinesbi.sbi", "axisbank.com",
            "kotak.com", "paytm.com", "phonepe.com", "binance.com", "coinbase.com",
            "chase.com", "citi.com", "wellsfargo.com", "bankofamerica.com", "dhl.com",
            "fedex.com", "linkedin.com", "adobe.com", "github.com"
    );

    private static final Pattern IPV4_PATTERN = Pattern.compile("^(?:\\d{1,3}\\.){3}\\d{1,3}$");
    private static final Pattern HEX_ENCODING_PATTERN = Pattern.compile("%[0-9a-fA-F]{2}");
    private static final Pattern REDIRECT_PARAM_PATTERN = Pattern.compile("(?i)(?:[?&](?:redirect|url|next|return|goto|dest|target|continue|redir)=)");
    private static final Pattern PHISHING_PATH_PATTERN = Pattern.compile("(?i)/(?:login|signin|sign-in|verify|verification|update|kyc|secure|account|password|reset|billing|wallet|claim|bonus|unlock|confirm|auth)");

    private final ExternalThreatIntelService externalThreatIntelService;

    public UrlAnalysisService(ExternalThreatIntelService externalThreatIntelService) {
        this.externalThreatIntelService = externalThreatIntelService;
    }

    public AnalysisResult analyze(String rawUrl) {
        return analyzeInternal(rawUrl, true);
    }

    /** Safe internal analysis used by Email/QR engines without spamming external APIs per embedded URL. */
    public AnalysisResult analyzeHeuristicOnly(String rawUrl) {
        return analyzeInternal(rawUrl, false);
    }

    private AnalysisResult analyzeInternal(String rawUrl, boolean queryExternalIntel) {
        if (rawUrl == null || rawUrl.isBlank()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_URL", "Please enter a valid URL.");
        }
        String trimmed = rawUrl.trim();
        if (trimmed.contains(" ") && !trimmed.contains("%20")) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_URL", "URLs cannot contain unencoded spaces.");
        }

        // Reject dangerous non-web executable URI schemes cleanly
        String lower = trimmed.toLowerCase();
        if (lower.startsWith("javascript:") || lower.startsWith("data:") || lower.startsWith("vbscript:") || lower.startsWith("file:")) {
            List<ThreatIndicatorDto> schemeIndicators = List.of(
                    new ThreatIndicatorDto("URL_DANGEROUS_SCHEME", "Dangerous URI Scheme", "CRITICAL", 85,
                            trimmed.substring(0, Math.min(40, trimmed.length())),
                            "Schemes like javascript:, data:, vbscript:, or file: can execute scripts or access local resources instead of opening a normal website.",
                            "URL_STRUCTURE")
            );
            return new AnalysisResult(
                    trimmed, "", 85, RiskLevel.CRITICAL, "Executable / Dangerous URI Scheme",
                    "UNAVAILABLE", "External lookup skipped for non-HTTP scheme.",
                    "Heuristic risk score 85/100 (CRITICAL). Dangerous executable URI scheme detected.",
                    schemeIndicators,
                    Map.of("scheme", lower.split(":")[0], "https", false, "defanged", UrlSanitizer.defang(trimmed))
            );
        }

        boolean hadExplicitScheme = lower.startsWith("http://") || lower.startsWith("https://");
        String normalized = UrlSanitizer.normalizeUrlCandidate(trimmed);
        String domain = UrlSanitizer.extractHostSafely(normalized);

        if (domain.isBlank() || (!domain.contains(".") && !domain.equals("localhost") && !IPV4_PATTERN.matcher(domain).matches())) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_URL",
                    "Could not extract a valid domain name. Example format: https://example.com");
        }

        List<ThreatIndicatorDto> indicators = new ArrayList<>();
        int score = 0;

        URI parsed = null;
        try {
            parsed = URI.create(normalized);
        } catch (Exception ignored) {
            indicators.add(new ThreatIndicatorDto("URL_MALFORMED_SYNTAX", "Malformed URL Syntax", "HIGH", 20,
                    UrlSanitizer.preview(trimmed, 80),
                    "The URL contains unusual syntax that may be intended to confuse browsers or security scanners.",
                    "URL_STRUCTURE"));
            score += 20;
        }

        String scheme = (parsed != null && parsed.getScheme() != null)
                ? parsed.getScheme().toLowerCase()
                : (lower.startsWith("https://") ? "https" : "http");
        String path = (parsed != null && parsed.getRawPath() != null) ? parsed.getRawPath() : "";
        String query = (parsed != null && parsed.getRawQuery() != null) ? parsed.getRawQuery() : "";

        // 1. HTTPS usage check
        boolean isHttps = "https".equals(scheme);
        if (!isHttps) {
            int pts = hadExplicitScheme ? 18 : 10;
            score += pts;
            indicators.add(new ThreatIndicatorDto("URL_NO_HTTPS", "Unencrypted HTTP Connection", "MEDIUM", pts,
                    scheme + "://",
                    "This URL uses plain HTTP instead of HTTPS. Data sent over HTTP is not encrypted and many phishing pages skip HTTPS.",
                    "TRANSPORT_SECURITY"));
        }

        // 2. IP-based URL detection
        boolean isIpHost = IPV4_PATTERN.matcher(domain).matches() || domain.startsWith("[") || domain.matches("^0x[0-9a-f]+$");
        if (isIpHost) {
            score += 32;
            indicators.add(new ThreatIndicatorDto("URL_IP_ADDRESS", "IP-Based Hostname", "HIGH", 32,
                    domain,
                    "Legitimate services rarely direct users to a raw IP address instead of a domain name. Attackers use IPs to bypass domain-based filters.",
                    "DOMAIN_INTELLIGENCE"));
        }

        // 3. URL Shortener detection
        boolean isShortener = URL_SHORTENERS.contains(domain) || URL_SHORTENERS.stream().anyMatch(s -> domain.endsWith("." + s));
        if (isShortener) {
            score += 24;
            indicators.add(new ThreatIndicatorDto("URL_SHORTENER", "URL Shortening Service Detected", "MEDIUM", 24,
                    domain,
                    "Shortened links conceal the true final destination. SCAMSHIELD never follows shortened links automatically for your safety.",
                    "REDIRECT_OBFUSCATION"));
        }

        // 4. '@' credential-masking / userinfo trickery
        String authorityRaw = normalized.replaceFirst("(?i)^https?://", "");
        int firstSlash = authorityRaw.indexOf('/');
        String authority = firstSlash >= 0 ? authorityRaw.substring(0, firstSlash) : authorityRaw;
        if (authority.contains("@")) {
            score += 34;
            indicators.add(new ThreatIndicatorDto("URL_AT_SYMBOL", "Misleading '@' Symbol in Authority", "CRITICAL", 34,
                    UrlSanitizer.preview(authority, 80),
                    "Anything before '@' in a URL authority is treated as a username and ignored by browsers as the real host—a classic phishing disguise.",
                    "DECEPTION"));
        }

        // 5. Suspicious characters / Punycode / excessive hyphens or digits
        if (domain.contains("xn--")) {
            score += 28;
            indicators.add(new ThreatIndicatorDto("URL_PUNYCODE", "Punycode / Homograph Domain Encoding", "HIGH", 28,
                    domain,
                    "Punycode ('xn--') domains can render lookalike non-Latin characters that mimic trusted brand names visually.",
                    "DECEPTION"));
        }
        long hyphenCount = domain.chars().filter(ch -> ch == '-').count();
        if (hyphenCount >= 3) {
            score += 14;
            indicators.add(new ThreatIndicatorDto("URL_EXCESSIVE_HYPHENS", "Excessive Hyphens in Domain", "MEDIUM", 14,
                    domain,
                    "Domains packed with hyphens (3+) are commonly used in phishing campaigns to stitch trusted keywords together.",
                    "DOMAIN_INTELLIGENCE"));
        }
        if (normalized.length() > 110) {
            score += 10;
            indicators.add(new ThreatIndicatorDto("URL_EXCESSIVE_LENGTH", "Unusually Long URL", "LOW", 10,
                    normalized.length() + " characters",
                    "Very long URLs are often used to push the suspicious real domain off-screen on phones or include tracking tokens.",
                    "URL_STRUCTURE"));
        }
        if (trimmed.indexOf("//", 8) >= 0) {
            score += 16;
            indicators.add(new ThreatIndicatorDto("URL_DOUBLE_SLASH", "Double-Slash Redirect Pattern", "MEDIUM", 16,
                    "// in path",
                    "Repeated '//' sequences inside a URL path may indicate open-redirect chaining to obscure the real target.",
                    "REDIRECT_OBFUSCATION"));
        }

        // 6. Suspicious subdomains check
        String[] labels = domain.split("\\.");
        int subdomainCount = isIpHost ? 0 : Math.max(0, labels.length - 2);
        if (subdomainCount >= 3) {
            score += 18;
            indicators.add(new ThreatIndicatorDto("URL_MANY_SUBDOMAINS", "Excessive Subdomain Depth", "MEDIUM", 18,
                    subdomainCount + " subdomains (" + domain + ")",
                    "Attackers stack multiple subdomains so the real controlling domain gets buried on the right side.",
                    "DOMAIN_INTELLIGENCE"));
        }

        // 7. High-risk TLD check
        String tld = (!isIpHost && labels.length >= 2) ? labels[labels.length - 1] : "";
        if (!tld.isBlank() && HIGH_RISK_TLDS.contains(tld)) {
            score += 20;
            indicators.add(new ThreatIndicatorDto("URL_SUSPICIOUS_TLD", "High-Abuse Top-Level Domain", "MEDIUM", 20,
                    "." + tld,
                    "The ." + tld + " domain extension is frequently favored for low-cost disposable phishing websites.",
                    "DOMAIN_INTELLIGENCE"));
        }

        // 8. Brand impersonation / lookalike check
        String rootDomain = getRegistrableDomain(labels);
        boolean isOfficialBrandDomain = SUSPICIOUS_OFFICIAL_DOMAINS.contains(rootDomain);
        if (!isOfficialBrandDomain && !isIpHost) {
            List<String> matchedBrands = BRAND_KEYWORDS.stream()
                    .filter(brand -> domain.contains(brand))
                    .toList();
            if (!matchedBrands.isEmpty()) {
                score += 28;
                indicators.add(new ThreatIndicatorDto("URL_BRAND_IMPERSONATION", "Possible Brand Impersonation", "HIGH", 28,
                        String.join(", ", matchedBrands) + " inside " + domain,
                        "A well-known brand name appears inside an unrelated domain (" + rootDomain + "). Attackers do this to borrow trust.",
                        "IMPERSONATION"));
            }
        }

        // 9. Suspicious URL encoding check
        Matcher hexMatcher = HEX_ENCODING_PATTERN.matcher(normalized);
        int encodedCount = 0;
        while (hexMatcher.find()) encodedCount++;
        if (encodedCount >= 3 || lower.contains("%00") || lower.contains("%2e%2e") || lower.contains("%25")) {
            int pts = (lower.contains("%00") || lower.contains("%25")) ? 22 : 14;
            score += pts;
            indicators.add(new ThreatIndicatorDto("URL_SUSPICIOUS_ENCODING", "Suspicious Percent-Encoding", "MEDIUM", pts,
                    encodedCount + " encoded tokens",
                    "Heavy or double percent-encoding can disguise malicious paths or keywords from human reviewers.",
                    "OBFUSCATION"));
        }

        // 10. Phishing path & redirect parameters check
        if (PHISHING_PATH_PATTERN.matcher(path).find() && !isOfficialBrandDomain) {
            score += 14;
            indicators.add(new ThreatIndicatorDto("URL_PHISHING_PATH", "Sensitive Account Action in Path", "MEDIUM", 14,
                    UrlSanitizer.preview(path, 60),
                    "Paths referencing login, verify, KYC, reset, or billing on an unrecognized domain are strong phishing indicators.",
                    "SOCIAL_ENGINEERING"));
        }
        if (!query.isBlank() && REDIRECT_PARAM_PATTERN.matcher("?" + query).find()) {
            score += 16;
            indicators.add(new ThreatIndicatorDto("URL_REDIRECT_PARAM", "Open-Redirect Query Parameter", "MEDIUM", 16,
                    UrlSanitizer.preview(query, 80),
                    "This link carries a redirect parameter that could bounce you to a completely different website after clicking.",
                    "REDIRECT_OBFUSCATION"));
        }

        // 11. Configurable non-standard port check
        int port = parsed != null ? parsed.getPort() : -1;
        if (port > 0 && port != 80 && port != 443) {
            score += 12;
            indicators.add(new ThreatIndicatorDto("URL_NON_STANDARD_PORT", "Non-Standard Web Port", "LOW", 12,
                    "Port " + port,
                    "Normal websites use ports 80 (HTTP) or 443 (HTTPS). Custom ports are sometimes used by temporary or unauthorized servers.",
                    "URL_STRUCTURE"));
        }

        // 12. Configurable external domain reputation check (never fabricates results)
        String intelStatus = "UNAVAILABLE";
        String intelSummary = "External reputation APIs not queried for embedded scan.";
        if (queryExternalIntel) {
            ExternalThreatIntelService.ReputationResult rep = externalThreatIntelService.lookupUrlReputation(normalized);
            intelStatus = rep.status();
            intelSummary = rep.summary();
            if (rep.scoreAdjustment() > 0) {
                score += rep.scoreAdjustment();
                indicators.add(new ThreatIndicatorDto("URL_EXTERNAL_REPUTATION", "External Reputation Flag", "CRITICAL",
                        rep.scoreAdjustment(), rep.status(), rep.summary(), "EXTERNAL_INTEL"));
            }
        }

        // Baseline minimal score for unverified third-party domains so we communicate nuance accurately
        int finalScore = Math.max(0, Math.min(100, score));
        if (finalScore == 0 && !isOfficialBrandDomain) {
            finalScore = 4; // Slight non-zero reminder that heuristic analysis ≠ 100% guarantee
        }
        RiskLevel riskLevel = RiskLevel.fromScore(finalScore);
        String category = classifyUrlCategory(indicators, riskLevel);

        String summary = String.format(
                "Heuristic risk score %d/100 (%s). %d security indicator(s) triggered for %s. " +
                        "Never treat a heuristic score alone as a guarantee of complete safety.",
                finalScore, riskLevel.getLabel(), indicators.size(), domain
        );

        Map<String, Object> meta = new LinkedHashMap<>();
        meta.put("scheme", scheme);
        meta.put("https", isHttps);
        meta.put("domain", domain);
        meta.put("rootDomain", rootDomain);
        meta.put("tld", tld);
        meta.put("subdomainCount", subdomainCount);
        meta.put("isIpAddress", isIpHost);
        meta.put("isUrlShortener", isShortener);
        meta.put("urlLength", normalized.length());
        meta.put("encodedTokenCount", encodedCount);
        meta.put("defangedUrl", UrlSanitizer.defang(normalized));
        meta.put("safeInspectionOnly", true);

        return new AnalysisResult(
                normalized, domain, finalScore, riskLevel, category,
                intelStatus, intelSummary, summary, indicators, meta
        );
    }

    private String getRegistrableDomain(String[] labels) {
        if (labels.length < 2) return String.join(".", labels);
        // Handle common 2-part ccTLDs like .co.in, .co.uk, .com.au
        if (labels.length >= 3 && Set.of("co", "com", "org", "net", "gov", "ac", "edu").contains(labels[labels.length - 2])
                && labels[labels.length - 1].length() == 2) {
            return labels[labels.length - 3] + "." + labels[labels.length - 2] + "." + labels[labels.length - 1];
        }
        return labels[labels.length - 2] + "." + labels[labels.length - 1];
    }

    private String classifyUrlCategory(List<ThreatIndicatorDto> indicators, RiskLevel riskLevel) {
        Set<String> rules = new HashSet<>();
        indicators.forEach(i -> rules.add(i.ruleCode()));
        if (rules.contains("URL_EXTERNAL_REPUTATION")) return "Confirmed External Threat Match";
        if (rules.contains("URL_BRAND_IMPERSONATION") || rules.contains("URL_AT_SYMBOL")) return "Brand Impersonation & Phishing";
        if (rules.contains("URL_IP_ADDRESS")) return "IP-Hosted Suspicious Link";
        if (rules.contains("URL_SHORTENER") || rules.contains("URL_REDIRECT_PARAM")) return "Obfuscated / Shortened Redirect";
        if (rules.contains("URL_PHISHING_PATH") && riskLevel != RiskLevel.LOW) return "Potential Credential Harvesting";
        if (riskLevel == RiskLevel.LOW) return "No Major Heuristic Red Flags";
        return "Suspicious URL Pattern";
    }
}
