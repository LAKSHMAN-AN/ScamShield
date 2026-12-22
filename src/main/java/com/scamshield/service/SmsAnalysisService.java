package com.scamshield.service;

import com.scamshield.dto.scan.ThreatIndicatorDto;
import com.scamshield.entity.RiskLevel;
import com.scamshield.util.UrlSanitizer;
import org.springframework.stereotype.Service;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class SmsAnalysisService {

    public record SmsAnalysisResult(
            int riskScore,
            RiskLevel riskLevel,
            String threatCategory,
            String extractedDomain,
            String summaryExplanation,
            List<ThreatIndicatorDto> indicators,
            List<String> suspiciousKeywords,
            Map<String, Object> metadata
    ) {}

    private record KeywordRule(String code, String title, String category, String severity, int score,
                               Pattern pattern, String explanation) {}

    private static final List<KeywordRule> RULES = List.of(
            new KeywordRule("SMS_OTP_SCAM", "OTP / Verification Code Solicitation", "Fake Bank / OTP Scam", "CRITICAL", 32,
                    Pattern.compile("(?i)\\b(share|send|forward|tell|verify|enter)\\b.{0,35}\\b(otp|one[ -]?time[ -]?password|pin|cvv|mpin|verification code)\\b|\\botp\\b.{0,25}\\b(share|expire|urgent|verify|required)\\b"),
                    "Legitimate banks and services never ask you to share or forward OTP, PIN, or CVV codes over SMS."),
            new KeywordRule("SMS_FAKE_BANK", "Bank Account / KYC Threat", "Fake Bank / KYC Scam", "HIGH", 26,
                    Pattern.compile("(?i)\\b(kyc|pan card|aadhaar|bank account|debit card|credit card|netbanking|sbi|hdfc|icici|axis)\\b.{0,45}\\b(block|blocked|suspend|suspended|freeze|frozen|deactivat|expire|update|verify|hold)\\b"),
                    "Scammers threaten immediate bank or KYC suspension to trigger panic and bypass careful verification."),
            new KeywordRule("SMS_LOTTERY", "Lottery / Prize / Cashback Lure", "Lottery & Prize Scam", "HIGH", 28,
                    Pattern.compile("(?i)\\b(won|winner|congratulations|lucky draw|lottery|jackpot|prize|reward points|claim (?:your|rs|inr|\\$)|free gift|cash prize)\\b"),
                    "Unexpected prize or lottery messages lure victims into paying release fees or revealing account credentials."),
            new KeywordRule("SMS_FAKE_JOB", "Fake Job / Easy Money Offer", "Fake Job Offer Scam", "HIGH", 24,
                    Pattern.compile("(?i)\\b(work from home|part[ -]?time job|earn (?:daily|rs|inr|\\$)|daily payout|telegram task|whatsapp job|like (?:youtube|videos)|no experience|hiring urgently|guaranteed income|registration fee)\\b"),
                    "Unrealistic income offers for simple tasks often lead to upfront fee traps or money-mule scams."),
            new KeywordRule("SMS_PAYMENT_FRAUD", "Urgent Payment / Refund Fraud", "Payment / UPI Fraud", "HIGH", 26,
                    Pattern.compile("(?i)\\b(upi|paytm|phonepe|gpay|refund|cashback|collect request|scan qr|send money|processing fee|customs fee|parcel hold|unpaid bill|electricity.{0,20}(?:disconnect|cut))\\b"),
                    "Messages demanding urgent payments, fees, or claiming you must approve a request to receive money are classic fraud tactics."),
            new KeywordRule("SMS_URGENCY", "High-Pressure Urgency Language", "Social Engineering", "MEDIUM", 16,
                    Pattern.compile("(?i)\\b(urgent|immediately|act now|within (?:\\d+ )?(?:mins?|minutes?|hours?|hrs?)|last chance|final notice|today only|expires? soon|warning|alert|suspended today)\\b"),
                    "Urgency pressure reduces the time you take to verify whether a message is genuine."),
            new KeywordRule("SMS_IMPERSONATION", "Authority / Organization Impersonation", "Impersonation Attempt", "MEDIUM", 16,
                    Pattern.compile("(?i)\\b(rbi|income tax|customs|police|cyber cell|fedex|dhl|india post|customer care|helpdesk|amazon support|netflix billing|apple support)\\b"),
                    "Impersonating government agencies, couriers, or famous brands makes fraudulent threats look intimidating or official."),
            new KeywordRule("SMS_REMOTE_APP", "Remote Access App Request", "Remote Takeover Scam", "CRITICAL", 30,
                    Pattern.compile("(?i)\\b(anydesk|teamviewer|quicksupport|rustdesk|screen share|download apk|install app)\\b"),
                    "Installing remote-control apps or unknown APKs at a stranger's request gives attackers direct control over your device.")
    );

    private final UrlAnalysisService urlAnalysisService;

    public SmsAnalysisService(UrlAnalysisService urlAnalysisService) {
        this.urlAnalysisService = urlAnalysisService;
    }

    public SmsAnalysisResult analyze(String message, String sender) {
        String text = message == null ? "" : message.trim();
        String senderClean = sender == null ? "" : sender.trim();

        List<ThreatIndicatorDto> indicators = new ArrayList<>();
        Set<String> matchedKeywords = new LinkedHashSet<>();
        int score = 0;
        String primaryCategory = "No Major Heuristic Red Flags";
        int highestRuleScore = 0;

        for (KeywordRule rule : RULES) {
            Matcher m = rule.pattern().matcher(text);
            if (m.find()) {
                String snippet = UrlSanitizer.preview(m.group(0), 80);
                matchedKeywords.add(snippet);
                score += rule.score();
                indicators.add(new ThreatIndicatorDto(
                        rule.code(), rule.title(), rule.severity(), rule.score(),
                        snippet, rule.explanation(), rule.category()
                ));
                if (rule.score() > highestRuleScore) {
                    highestRuleScore = rule.score();
                    primaryCategory = rule.category();
                }
            }
        }

        // Analyze embedded URLs safely without visiting them
        List<String> urls = UrlSanitizer.extractUrlsFromText(text);
        String extractedDomain = "";
        int maxUrlScore = 0;
        for (String u : urls) {
            try {
                UrlAnalysisService.AnalysisResult ur = urlAnalysisService.analyzeHeuristicOnly(u);
                if (extractedDomain.isBlank()) extractedDomain = ur.domain();
                if (ur.riskScore() > maxUrlScore) maxUrlScore = ur.riskScore();
                if (Boolean.TRUE.equals(ur.metadata().get("isUrlShortener"))) {
                    score += 20;
                    matchedKeywords.add(ur.domain());
                    indicators.add(new ThreatIndicatorDto(
                            "SMS_SHORTENED_LINK", "Suspicious Shortened Link in SMS", "HIGH", 20,
                            ur.domain(),
                            "Shortened links inside text messages conceal the real destination and are widely used in smishing campaigns.",
                            "LINK_OBFUSCATION"
                    ));
                } else if (ur.riskScore() >= 30) {
                    int add = Math.min(24, ur.riskScore() / 3);
                    score += add;
                    matchedKeywords.add(ur.domain());
                    indicators.add(new ThreatIndicatorDto(
                            "SMS_RISKY_URL", "Suspicious Embedded Link", ur.riskScore() >= 60 ? "HIGH" : "MEDIUM", add,
                            ur.domain(),
                            "Embedded link scored " + ur.riskScore() + "/100 in SCAMSHIELD URL analysis (" + ur.threatCategory() + ").",
                            "LINK_ANALYSIS"
                    ));
                }
            } catch (Exception ignored) {
                // Ignore malformed partial token
            }
        }

        // Check sender ID quirks (personal 10-digit number pretending to be a bank)
        boolean numericSender = senderClean.matches("^\\+?\\d{8,15}$");
        if (numericSender && score >= 24) {
            score += 12;
            indicators.add(new ThreatIndicatorDto(
                    "SMS_PERSONAL_NUMBER_IMPERSONATION", "Official Claim from Personal Number", "MEDIUM", 12,
                    senderClean,
                    "Banks and official organizations normally send automated alerts from verified alphanumeric sender headers, not personal phone numbers.",
                    "IMPERSONATION"
            ));
        }

        // All-caps / excessive exclamation heuristic
        long exclamations = text.chars().filter(c -> c == '!').count();
        if (exclamations >= 3) {
            score += 8;
            indicators.add(new ThreatIndicatorDto(
                    "SMS_EXCESSIVE_PUNCTUATION", "Alarmist Punctuation", "LOW", 8,
                    exclamations + " exclamation marks",
                    "Excessive exclamation marks are commonly used to manufacture excitement or panic.",
                    "SOCIAL_ENGINEERING"
            ));
        }

        int finalScore = Math.max(0, Math.min(100, score));
        RiskLevel riskLevel = RiskLevel.fromScore(finalScore);
        if (indicators.isEmpty()) {
            primaryCategory = "No Major Heuristic Red Flags";
        } else if (riskLevel == RiskLevel.LOW && highestRuleScore == 0) {
            primaryCategory = "Minor Caution Signals";
        }

        String summary = String.format(
                "Heuristic SMS risk score %d/100 (%s). Primary category: %s. %d indicator(s) matched. " +
                        "Note: this is an explainable rule-based risk score, not a statistically validated probability.",
                finalScore, riskLevel.getLabel(), primaryCategory, indicators.size()
        );

        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("sender", senderClean.isBlank() ? "Not provided" : senderClean);
        metadata.put("messageLength", text.length());
        metadata.put("embeddedUrlCount", urls.size());
        metadata.put("embeddedUrlsDefanged", urls.stream().map(UrlSanitizer::defang).toList());
        metadata.put("suspiciousKeywords", new ArrayList<>(matchedKeywords));
        metadata.put("scoreType", "HEURISTIC_RULE_SCORE_NOT_PROBABILITY");

        return new SmsAnalysisResult(
                finalScore, riskLevel, primaryCategory, extractedDomain, summary,
                indicators, new ArrayList<>(matchedKeywords), metadata
        );
    }
}
