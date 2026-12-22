package com.scamshield.service;

import com.scamshield.dto.scan.ThreatIndicatorDto;
import com.scamshield.entity.RiskLevel;
import com.scamshield.util.UrlSanitizer;
import org.springframework.stereotype.Service;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class EmailAnalysisService {

    public record EmailAnalysisResult(
            int riskScore,
            RiskLevel riskLevel,
            String threatCategory,
            String extractedDomain,
            String summaryExplanation,
            List<ThreatIndicatorDto> indicators,
            Map<String, Object> metadata
    ) {}

    private static final Set<String> FREE_MAIL_DOMAINS = Set.of(
            "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com",
            "protonmail.com", "aol.com", "yandex.com", "mail.com", "gmx.com"
    );

    private static final Pattern BRAND_CLAIM_PATTERN = Pattern.compile(
            "(?i)\\b(paypal|apple|microsoft|google|amazon|netflix|bank|hdfc|icici|sbi|chase|citibank|dhl|fedex|irs|income tax|hr department|it support|payroll|security team|helpdesk)\\b"
    );
    private static final Pattern CREDENTIAL_REQUEST = Pattern.compile(
            "(?i)\\b(password|login|sign[ -]?in|verify your account|confirm your identity|reset your password|mailbox|credentials|otp|ssn|pin|security code)\\b"
    );
    private static final Pattern PAYMENT_REQUEST = Pattern.compile(
            "(?i)\\b(wire transfer|invoice|gift card|crypto|bitcoin|usdt|bank transfer|overdue payment|refund|upi|payment required|remittance|routing number)\\b"
    );
    private static final Pattern URGENCY_PATTERN = Pattern.compile(
            "(?i)\\b(urgent|immediate action|within 24 hours|expires? today|account (?:will be )?(?:suspended|closed|locked|terminated)|final warning|action required|do not ignore|act immediately)\\b"
    );
    private static final Pattern GENERIC_GREETING = Pattern.compile(
            "(?i)^\\s*(dear (?:customer|user|valued customer|member|sir/madam|account holder|employee)|hello user)\\b"
    );
    private static final Pattern RISKY_ATTACHMENT_MENTION = Pattern.compile(
            "(?i)\\b[\\w.-]+\\.(?:exe|scr|bat|cmd|ps1|vbs|js|jar|zip|rar|7z|iso|html|htm|docm|xlsm|pptm|apk)\\b|\\b(attached (?:invoice|receipt|file|document|form|resume|statement))\\b"
    );

    private final UrlAnalysisService urlAnalysisService;

    public EmailAnalysisService(UrlAnalysisService urlAnalysisService) {
        this.urlAnalysisService = urlAnalysisService;
    }

    public EmailAnalysisResult analyze(String sender, String subject, String body, String mentionedAttachments) {
        String senderClean = sender == null ? "" : sender.trim();
        String subjectClean = subject == null ? "" : subject.trim();
        String bodyClean = body == null ? "" : body.trim();
        String attachmentsClean = mentionedAttachments == null ? "" : mentionedAttachments.trim();
        String combined = (subjectClean + "\n" + bodyClean + "\n" + attachmentsClean).trim();

        List<ThreatIndicatorDto> indicators = new ArrayList<>();
        int score = 0;

        // 1. Sender claim & free-email mismatch
        String senderDomain = "";
        Matcher emailMatch = Pattern.compile("([a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}))").matcher(senderClean);
        if (emailMatch.find()) {
            senderDomain = emailMatch.group(2).toLowerCase();
        }
        boolean claimsBrand = BRAND_CLAIM_PATTERN.matcher(senderClean + " " + subjectClean).find();
        if (!senderDomain.isBlank() && FREE_MAIL_DOMAINS.contains(senderDomain) && claimsBrand) {
            score += 24;
            indicators.add(new ThreatIndicatorDto(
                    "EMAIL_FREE_DOMAIN_IMPERSONATION", "Official Claim from Free Email Provider", "HIGH", 24,
                    senderClean,
                    "The message claims to represent a bank, company, or IT/HR team, yet uses a personal free email domain (" + senderDomain + ").",
                    "IMPERSONATION"
            ));
        } else if (!senderDomain.isBlank() && senderDomain.matches(".*(xyz|top|click|gq|tk|ml|info|buzz)$")) {
            score += 20;
            indicators.add(new ThreatIndicatorDto(
                    "EMAIL_SUSPICIOUS_SENDER_DOMAIN", "High-Risk Sender Domain", "MEDIUM", 20,
                    senderDomain,
                    "The sender email uses a domain extension frequently associated with disposable phishing infrastructure.",
                    "IMPERSONATION"
            ));
        }

        // 2. Urgency-based language
        Matcher urg = URGENCY_PATTERN.matcher(combined);
        if (urg.find()) {
            score += 18;
            indicators.add(new ThreatIndicatorDto(
                    "EMAIL_URGENCY", "Urgency or Account Threat Language", "MEDIUM", 18,
                    UrlSanitizer.preview(urg.group(0), 70),
                    "Phishing emails fabricate tight deadlines or threaten suspension to rush victims into clicking before checking.",
                    "SOCIAL_ENGINEERING"
            ));
        }

        // 3. Credential requests
        Matcher cred = CREDENTIAL_REQUEST.matcher(combined);
        if (cred.find()) {
            score += 22;
            indicators.add(new ThreatIndicatorDto(
                    "EMAIL_CREDENTIAL_REQUEST", "Credential / Login Request Detected", "HIGH", 22,
                    UrlSanitizer.preview(cred.group(0), 70),
                    "Emails asking you to confirm passwords, sign in via a link, or share verification codes are classic credential-harvesting lures.",
                    "CREDENTIAL_THEFT"
            ));
        }

        // 4. Payment requests
        Matcher pay = PAYMENT_REQUEST.matcher(combined);
        if (pay.find()) {
            score += 20;
            indicators.add(new ThreatIndicatorDto(
                    "EMAIL_PAYMENT_REQUEST", "Financial / Payment Request Pattern", "HIGH", 20,
                    UrlSanitizer.preview(pay.group(0), 70),
                    "Unexpected requests for wire transfers, gift cards, crypto, or urgent invoices should always be verified out-of-band.",
                    "FINANCIAL_FRAUD"
            ));
        }

        // 5. Generic impersonation greeting
        if (GENERIC_GREETING.matcher(bodyClean).find()) {
            score += 10;
            indicators.add(new ThreatIndicatorDto(
                    "EMAIL_GENERIC_GREETING", "Generic Impersonal Greeting", "LOW", 10,
                    "Generic salutation",
                    "Legitimate organizations you hold accounts with typically greet you by name rather than 'Dear User' or 'Dear Customer'.",
                    "IMPERSONATION"
            ));
        }

        // 6. Mentioned suspicious attachment (transparently states text-only inspection!)
        Matcher att = RISKY_ATTACHMENT_MENTION.matcher(bodyClean + " " + attachmentsClean);
        if (att.find()) {
            String found = UrlSanitizer.preview(att.group(0), 80);
            boolean executableMention = found.matches("(?i).*\\.(exe|scr|bat|cmd|ps1|vbs|js|jar|iso|html|htm|docm|xlsm|pptm|apk)$");
            int pts = executableMention ? 26 : 12;
            score += pts;
            indicators.add(new ThreatIndicatorDto(
                    "EMAIL_ATTACHMENT_MENTION", executableMention ? "Risky Attachment Type Mentioned" : "Attachment Reference Found",
                    executableMention ? "HIGH" : "LOW", pts,
                    found,
                    "Text references an attachment. SCAMSHIELD analyzes pasted text only and does NOT inspect actual email attachment binaries.",
                    "ATTACHMENT_CAUTION"
            ));
        }

        // 7. Embedded URL extraction & safe analysis
        List<String> urls = UrlSanitizer.extractUrlsFromText(bodyClean);
        List<Map<String, Object>> analyzedUrls = new ArrayList<>();
        String extractedDomain = senderDomain;
        int maxUrlScore = 0;

        for (String u : urls) {
            try {
                UrlAnalysisService.AnalysisResult ur = urlAnalysisService.analyzeHeuristicOnly(u);
                if (extractedDomain.isBlank()) extractedDomain = ur.domain();
                maxUrlScore = Math.max(maxUrlScore, ur.riskScore());
                analyzedUrls.add(Map.of(
                        "urlDefanged", UrlSanitizer.defang(ur.normalizedUrl()),
                        "domain", ur.domain(),
                        "riskScore", ur.riskScore(),
                        "riskLevel", ur.riskLevel().name(),
                        "category", ur.threatCategory()
                ));
                if (ur.riskScore() >= 30) {
                    int add = Math.min(28, ur.riskScore() / 3 + 4);
                    score += add;
                    indicators.add(new ThreatIndicatorDto(
                            "EMAIL_SUSPICIOUS_URL", "Suspicious Embedded Link",
                            ur.riskScore() >= 60 ? "HIGH" : "MEDIUM", add,
                            ur.domain() + " (score " + ur.riskScore() + ")",
                            "Embedded link triggered URL intelligence warnings: " + ur.threatCategory() + ". Never visited by SCAMSHIELD.",
                            "LINK_ANALYSIS"
                    ));
                }
            } catch (Exception ignored) {
                // Skip invalid candidate
            }
        }

        int finalScore = Math.max(0, Math.min(100, score));
        RiskLevel riskLevel = RiskLevel.fromScore(finalScore);
        String category = classifyEmailCategory(indicators, riskLevel);

        String summary = String.format(
                "Heuristic email phishing score %d/100 (%s). Detected %d indicator(s) and %d embedded link(s). " +
                        "Note: pasted text analysis cannot inspect raw email headers (SPF/DKIM/DMARC) or actual attachment binaries.",
                finalScore, riskLevel.getLabel(), indicators.size(), urls.size()
        );

        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("sender", senderClean.isBlank() ? "Not provided" : senderClean);
        metadata.put("senderDomain", senderDomain);
        metadata.put("subject", subjectClean.isBlank() ? "Not provided" : subjectClean);
        metadata.put("embeddedUrlCount", urls.size());
        metadata.put("analyzedUrls", analyzedUrls);
        metadata.put("maxEmbeddedUrlScore", maxUrlScore);
        metadata.put("attachmentInspectionNote", "SCAMSHIELD inspects attachment names/mentions in pasted text only; it does not claim to scan actual uploaded email attachments.");
        metadata.put("scoreType", "HEURISTIC_RULE_SCORE_NOT_PROBABILITY");

        return new EmailAnalysisResult(finalScore, riskLevel, category, extractedDomain, summary, indicators, metadata);
    }

    private String classifyEmailCategory(List<ThreatIndicatorDto> indicators, RiskLevel riskLevel) {
        Set<String> codes = new HashSet<>();
        indicators.forEach(i -> codes.add(i.ruleCode()));
        if (codes.contains("EMAIL_CREDENTIAL_REQUEST") && (codes.contains("EMAIL_SUSPICIOUS_URL") || codes.contains("EMAIL_URGENCY")))
            return "Credential Harvesting Phishing";
        if (codes.contains("EMAIL_PAYMENT_REQUEST")) return "Business Email / Payment Fraud";
        if (codes.contains("EMAIL_ATTACHMENT_MENTION") && riskLevel != RiskLevel.LOW) return "Suspicious Attachment Lure";
        if (codes.contains("EMAIL_FREE_DOMAIN_IMPERSONATION") || codes.contains("EMAIL_SUSPICIOUS_SENDER_DOMAIN"))
            return "Brand / Sender Impersonation";
        if (riskLevel == RiskLevel.LOW) return "No Major Heuristic Red Flags";
        return "Potential Phishing Email";
    }
}
