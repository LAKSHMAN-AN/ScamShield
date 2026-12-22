package com.scamshield.service;

import com.scamshield.entity.RiskLevel;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThat;

@ExtendWith(MockitoExtension.class)
class EmailAnalysisServiceTest {

    @Mock
    private ExternalThreatIntelService externalIntelService;

    private EmailAnalysisService emailService;

    @BeforeEach
    void setUp() {
        emailService = new EmailAnalysisService(new UrlAnalysisService(externalIntelService));
    }

    @Test
    void detectsCredentialPhishingEmailWithFreeMailSpoofAndAttachmentMention() {
        var res = emailService.analyze(
                "PayPal Security <verify-alerts@gmail.com>",
                "Urgent: Verify your account within 24 hours",
                "Dear Customer, your account will be suspended. Reset your password at http://paypal-check.xyz/login and open invoice.html.",
                "invoice.html");
        assertThat(res.riskScore()).isGreaterThanOrEqualTo(80);
        assertThat(res.riskLevel()).isEqualTo(RiskLevel.CRITICAL);
        assertThat(res.indicators()).extracting("ruleCode")
                .contains("EMAIL_FREE_DOMAIN_IMPERSONATION", "EMAIL_URGENCY", "EMAIL_CREDENTIAL_REQUEST", "EMAIL_ATTACHMENT_MENTION", "EMAIL_SUSPICIOUS_URL");
        assertThat(String.valueOf(res.metadata().get("attachmentInspectionNote"))).containsIgnoringCase("does not claim to scan actual");
    }

    @Test
    void benignEmailScoresLow() {
        var res = emailService.analyze(
                "colleague@company.com",
                "Weekly sprint retro notes",
                "Hi team, here are the notes from today's retrospective meeting. Let me know if anything is missing.",
                "");
        assertThat(res.riskLevel()).isEqualTo(RiskLevel.LOW);
    }
}
