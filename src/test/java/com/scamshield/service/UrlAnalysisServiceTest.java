package com.scamshield.service;

import com.scamshield.entity.RiskLevel;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;

@ExtendWith(MockitoExtension.class)
class UrlAnalysisServiceTest {

    @Mock
    private ExternalThreatIntelService externalIntelService;

    private UrlAnalysisService service;

    @BeforeEach
    void setUp() {
        lenient().when(externalIntelService.lookupUrlReputation(anyString()))
                .thenReturn(new ExternalThreatIntelService.ReputationResult(
                        "UNAVAILABLE", "Not configured", 0, false));
        service = new UrlAnalysisService(externalIntelService);
    }

    @Test
    void detectsPhishingLookalikeUrlAsHighOrCritical() {
        var res = service.analyze("http://secure-verify-paypal.login-check.xyz/account/update?redirect=http://evil.top");
        assertThat(res.riskScore()).isGreaterThanOrEqualTo(80);
        assertThat(res.riskLevel()).isEqualTo(RiskLevel.CRITICAL);
        assertThat(res.indicators()).extracting("ruleCode")
                .contains("URL_NO_HTTPS", "URL_BRAND_IMPERSONATION", "URL_SUSPICIOUS_TLD", "URL_PHISHING_PATH", "URL_REDIRECT_PARAM");
        assertThat(res.externalIntelStatus()).isEqualTo("UNAVAILABLE");
    }

    @Test
    void detectsIpBasedUrlWithEncoding() {
        var res = service.analyze("http://192.168.1.50/login%20verify%252f%20bank");
        assertThat(res.riskScore()).isGreaterThanOrEqualTo(60);
        assertThat(res.indicators()).extracting("ruleCode")
                .contains("URL_IP_ADDRESS", "URL_SUSPICIOUS_ENCODING", "URL_NO_HTTPS");
    }

    @Test
    void detectsUrlShortener() {
        var res = service.analyze("https://bit.ly/free-kyc");
        assertThat(res.indicators()).extracting("ruleCode").contains("URL_SHORTENER");
    }

    @Test
    void detectsAtSymbolDeceptionAndPunycode() {
        var res = service.analyze("https://paypal.com@xn--pple-43d.xyz/signin");
        assertThat(res.indicators()).extracting("ruleCode")
                .contains("URL_AT_SYMBOL", "URL_PUNYCODE", "URL_SUSPICIOUS_TLD");
    }

    @Test
    void flagsJavascriptSchemeAsCritical() {
        var res = service.analyze("javascript:alert(1)");
        assertThat(res.riskLevel()).isEqualTo(RiskLevel.CRITICAL);
        assertThat(res.indicators()).extracting("ruleCode").contains("URL_DANGEROUS_SCHEME");
    }

    @Test
    void scoresCleanOfficialHttpsUrlAsLowRisk() {
        var res = service.analyze("https://docs.github.com/en/get-started");
        assertThat(res.riskLevel()).isEqualTo(RiskLevel.LOW);
        assertThat(res.riskScore()).isLessThan(30);
    }

    @Test
    void rejectsInvalidUrlWithoutDomain() {
        assertThatThrownBy(() -> service.analyze("not-a-valid-domain"))
                .hasMessageContaining("domain");
    }
}
