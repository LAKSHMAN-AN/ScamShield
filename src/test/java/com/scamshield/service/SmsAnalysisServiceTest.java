package com.scamshield.service;

import com.scamshield.entity.RiskLevel;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThat;

@ExtendWith(MockitoExtension.class)
class SmsAnalysisServiceTest {

    @Mock
    private ExternalThreatIntelService externalIntelService;

    private SmsAnalysisService smsService;

    @BeforeEach
    void setUp() {
        UrlAnalysisService urlService = new UrlAnalysisService(externalIntelService);
        smsService = new SmsAnalysisService(urlService);
    }

    @Test
    void detectsBankOtpShortenerSmishing() {
        var res = smsService.analyze(
                "URGENT: Your SBI bank account will be blocked in 2 hours! Share OTP immediately at bit.ly/kyc-fast!!!",
                "+919876543210");
        assertThat(res.riskScore()).isGreaterThanOrEqualTo(80);
        assertThat(res.riskLevel()).isEqualTo(RiskLevel.CRITICAL);
        assertThat(res.suspiciousKeywords()).isNotEmpty();
        assertThat(res.indicators()).extracting("ruleCode")
                .contains("SMS_OTP_SCAM", "SMS_FAKE_BANK", "SMS_SHORTENED_LINK", "SMS_URGENCY", "SMS_PERSONAL_NUMBER_IMPERSONATION");
    }

    @Test
    void detectsLotteryPrizeScam() {
        var res = smsService.analyze(
                "Congratulations! You have won Rs 50,000 lucky draw lottery prize. Act now to claim your free gift!",
                "PRIZE-01");
        assertThat(res.riskScore()).isGreaterThanOrEqualTo(30);
        assertThat(res.threatCategory()).containsIgnoringCase("Lottery");
    }

    @Test
    void detectsFakeJobOfferScam() {
        var res = smsService.analyze(
                "Part-time work from home job! Earn daily income liking YouTube videos via Telegram task group.",
                "+14155550100");
        assertThat(res.indicators()).extracting("ruleCode").contains("SMS_FAKE_JOB");
    }

    @Test
    void benignAppointmentReminderScoresLow() {
        var res = smsService.analyze(
                "Reminder: Your library book is due this Friday at 5 PM. Thank you.",
                "LIBRARY");
        assertThat(res.riskLevel()).isEqualTo(RiskLevel.LOW);
        assertThat(res.riskScore()).isLessThan(30);
    }
}
