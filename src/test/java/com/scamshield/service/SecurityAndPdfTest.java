package com.scamshield.service;

import com.scamshield.config.AppProperties;
import com.scamshield.entity.*;
import com.scamshield.security.JwtService;
import com.scamshield.security.UserPrincipal;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;

class SecurityAndPdfTest {

    @Test
    void jwtServiceGeneratesAndValidatesToken() {
        AppProperties props = new AppProperties();
        String secret = Base64.getEncoder().encodeToString("0123456789abcdef0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8));
        props.getJwt().setSecret(secret);
        props.getJwt().setExpirationMs(3600_000L);

        JwtService jwtService = new JwtService(props);
        try {
            var m = JwtService.class.getDeclaredMethod("init");
            m.setAccessible(true);
            m.invoke(jwtService);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }

        User user = new User();
        user.setId(42L);
        user.setFullName("Test Analyst");
        user.setEmail("analyst@scamshield.test");
        user.setPasswordHash("hashed");
        user.setRole(new Role(RoleName.ROLE_USER, "User"));
        UserPrincipal principal = new UserPrincipal(user);

        String token = jwtService.generateToken(principal);
        assertThat(jwtService.isValid(token)).isTrue();
        assertThat(jwtService.extractEmail(token)).isEqualTo("analyst@scamshield.test");
        assertThat(jwtService.isValid(token + "tampered")).isFalse();
    }

    @Test
    void pdfReportServiceProducesValidPdfBytes() {
        PdfReportService pdfService = new PdfReportService(null, null, null, null);
        Scan scan = new Scan();
        scan.setScanReference("SCN-TEST1234");
        scan.setScanType(ScanType.URL);
        scan.setTargetPreview("http://verify-paypal.xyz/login");
        scan.setTargetContent("http://verify-paypal.xyz/login");
        scan.setExtractedDomain("verify-paypal.xyz");
        scan.setRiskScore(82);
        scan.setRiskLevel(RiskLevel.CRITICAL);
        scan.setThreatCategory("Brand Impersonation & Phishing");
        scan.setSummaryExplanation("Test summary explanation.");
        scan.setWhyWhatDetected("Lookalike domain detected.");
        scan.setWhyIsDangerous("Attempts credential theft.");
        scan.setWhyUserAffected("Account takeover risk.");
        scan.setWhyWhatToDo("Do not click or sign in.");
        scan.setWhyHowToAvoid("Check root domain carefully.");
        scan.setRecommendedAction("BLOCK AND REPORT");
        scan.setCreatedAt(Instant.now());
        scan.addIndicator(new ThreatIndicator("URL_BRAND_IMPERSONATION", "Brand Impersonation",
                "HIGH", 28, "paypal", "Lookalike subdomain", "IMPERSONATION"));

        byte[] pdf = pdfService.buildPdfBytes(scan);
        assertThat(pdf).isNotEmpty();
        assertThat(new String(pdf, 0, 5, StandardCharsets.US_ASCII)).isEqualTo("%PDF-");
    }
}
