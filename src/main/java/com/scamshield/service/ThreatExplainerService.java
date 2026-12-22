package com.scamshield.service;

import com.scamshield.dto.scan.ExplainerDto;
import com.scamshield.dto.scan.ThreatIndicatorDto;
import com.scamshield.entity.RiskLevel;
import com.scamshield.entity.ScanType;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.stream.Collectors;

@Service
public class ThreatExplainerService {

    public ExplainerDto buildExplainer(ScanType type, RiskLevel riskLevel, String category,
                                       List<ThreatIndicatorDto> indicators, String domainOrHint) {
        String topSignals = indicators.stream()
                .limit(3)
                .map(ThreatIndicatorDto::title)
                .collect(Collectors.joining(", "));
        if (topSignals.isBlank()) {
            topSignals = "no major heuristic red flags";
        }

        if (riskLevel == RiskLevel.LOW) {
            return switch (type) {
                case URL -> new ExplainerDto(
                        "Heuristic analysis checked " + (domainOrHint == null || domainOrHint.isBlank() ? "this link" : domainOrHint)
                                + " across structural, domain, encoding, and protocol checks and found " + topSignals + ".",
                        "A low heuristic score does NOT guarantee a website is completely safe. Newly created or compromised legitimate sites can still carry risk.",
                        "If a low-scoring site turns out to be malicious, entering passwords or card details there could still expose your account.",
                        "Double-check the exact domain spelling in your browser bar and make sure you expected to visit this website.",
                        "Use bookmarks for banking, shopping, and work logins, and avoid entering sensitive data from unsolicited links."
                );
                case SMS -> new ExplainerDto(
                        "The message text was reviewed for scam keywords, urgency pressure, impersonation, and risky links. Result: " + topSignals + ".",
                        "Clever scammers sometimes write polite, realistic messages that avoid common trigger phrases.",
                        "Responding to an unexpected sender can still reveal personal details or confirm that your phone number is active.",
                        "Verify who sent the message through an official app or saved phone number before replying or tapping anything.",
                        "Stay skeptical of unexpected texts asking for actions, money, or codes—even when the wording looks calm."
                );
                case EMAIL -> new ExplainerDto(
                        "The email text and any embedded links were reviewed for phishing patterns and found " + topSignals + ".",
                        "Heuristic text analysis alone cannot inspect hidden headers, attached binaries, or subtle social engineering.",
                        "If an unexpected message is spoofed, acting on instructions inside could still lead to data exposure.",
                        "Confirm the sender's email address manually and contact them via a known channel if the request involves money or logins.",
                        "Never trust display names alone, and avoid opening unexpected attachments without independent confirmation."
                );
                case QR -> new ExplainerDto(
                        "The QR code was decoded offline and its payload was inspected without visiting any destination. Result: " + topSignals + ".",
                        "QR codes hide their real destination from the human eye, so even harmless-looking payloads deserve context verification.",
                        "Scanning untrusted stickers placed over legitimate QR codes can redirect you to fraudulent pages or payment requests.",
                        "Review the extracted destination shown above and confirm it matches the merchant or sign you expect.",
                        "Physically check public QR stickers for tampering and always preview the full address before opening or paying."
                );
            };
        }

        // MEDIUM / HIGH / CRITICAL explainers tailored to scan type & detected threat category
        String catLower = category == null ? "" : category.toLowerCase();
        if (type == ScanType.SMS) {
            if (catLower.contains("otp") || catLower.contains("bank")) {
                return new ExplainerDto(
                        "This SMS shows classic bank or OTP scam warning signs: " + topSignals + ".",
                        "Criminals impersonate banks to create panic about blocked accounts or pending KYC updates so you rush and stop verifying.",
                        "If you share an OTP or enter banking credentials through their link, attackers can log in and transfer money within seconds.",
                        "Stop immediately. Do not reply, do not share any OTP/PIN, and do not tap links. Call your bank using the official number on your card or app.",
                        "Remember: real banks never ask for OTPs, CVVs, or urgent password resets via SMS links."
                );
            }
            if (catLower.contains("lottery") || catLower.contains("prize")) {
                return new ExplainerDto(
                        "This message matches lottery or prize scam patterns: " + topSignals + ".",
                        "Fake prize notices promise free cash or gifts to lure victims into paying 'processing fees' or revealing bank details.",
                        "You could lose money through upfront fee transfers or expose your identity to repeated follow-up scams.",
                        "Ignore and delete the message. Do not pay any release fee or submit personal ID documents.",
                        "If you never entered a contest, you cannot win it. Treat unexpected prize claims as red flags."
                );
            }
            if (catLower.contains("job")) {
                return new ExplainerDto(
                        "This text resembles a fake job or task scam: " + topSignals + ".",
                        "Scammers advertise unrealistic daily income for simple tasks, then ask victims to pay 'registration deposits' or move to encrypted chat apps.",
                        "Victims often lose escalating deposits, personal identity scans, or get tricked into moving stolen funds.",
                        "Block the sender and do not pay any upfront fee or share government ID over SMS/messaging apps.",
                        "Verify job listings directly on official company career pages and never pay money to get hired."
                );
            }
            return new ExplainerDto(
                    "Multiple suspicious text-message scam signals were detected: " + topSignals + ".",
                    "Fraudulent messages rely on urgency, payment lures, or disguised links to pressure you into acting before thinking.",
                    "Acting on this message could expose your phone number, bank account, UPI wallet, or personal credentials.",
                    "Do not tap any links, make payments, or share codes. Independently verify the claim via an official app or phone number.",
                    "Slow down whenever a text demands immediate action, money, or secrecy, and enable spam filtering on your phone."
            );
        }

        if (type == ScanType.EMAIL) {
            return new ExplainerDto(
                    "This email triggered phishing indicators including: " + topSignals + ".",
                    "Phishing emails pretend to be trusted organizations or coworkers to steal passwords, trigger fraudulent payments, or deliver risky files.",
                    "Clicking a fake login link or following payment instructions can lead to account takeover, stolen personal data, or financial loss.",
                    "Do not click links, reply with credentials, or open any mentioned attachments. Report this message as phishing and verify separately.",
                    "Inspect the full sender email domain (not just the display name), enable multi-factor authentication (MFA), and double-check urgent requests."
            );
        }

        if (type == ScanType.QR) {
            return new ExplainerDto(
                    "The decoded QR payload triggered security warnings: " + topSignals + ".",
                    "Attackers exploit QR codes ('quishing') because people cannot read the hidden link or payment instructions before scanning.",
                    "Opening an untrusted QR link or approving an unexpected payment request can steal logins or send money straight to a scammer.",
                    "Do NOT open the extracted destination or confirm any payment. Delete or ignore the QR image and ask the source for an official verified link.",
                    "Check public QR signs for stick-on overlays and always scan suspicious QR codes with a preview tool like SCAMSHIELD first."
            );
        }

        // URL default
        return new ExplainerDto(
                "This web address triggered suspicious URL intelligence checks: " + topSignals + ".",
                "Phishing and fraud sites disguise their true web address using misleading subdomains, lookalike words, URL shorteners, unencrypted HTTP, or raw IP addresses.",
                "Opening and signing into this page could hand your password, banking details, or session cookies directly to attackers.",
                "Do not visit this link or enter any personal information. Navigate to the real service yourself by typing its known official address.",
                "Always read domains from right to left (focusing on the part just before the first '/'), prefer HTTPS, and pause before clicking urgent links."
        );
    }

    public String recommendedActionFor(RiskLevel riskLevel) {
        return switch (riskLevel) {
            case LOW -> "LOW HEURISTIC RISK — Stay cautious and verify the website or sender context before sharing sensitive information. Heuristic checks cannot guarantee 100% safety.";
            case MEDIUM -> "PROCEED WITH CAUTION — Do not submit passwords, OTPs, or payment details until you verify the source through an official channel.";
            case HIGH -> "AVOID INTERACTION — High risk of phishing or fraud detected. Do not click, reply, download files, or share personal details.";
            case CRITICAL -> "BLOCK & REPORT — Critical fraud indicators detected. Do not visit or interact. Block the sender and report to the impersonated organization.";
        };
    }
}
