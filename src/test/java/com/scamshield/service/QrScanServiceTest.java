package com.scamshield.service;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.client.j2se.MatrixToImageWriter;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import com.scamshield.config.AppProperties;
import com.scamshield.entity.RiskLevel;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockMultipartFile;

import java.io.ByteArrayOutputStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;

@ExtendWith(MockitoExtension.class)
class QrScanServiceTest {

    @Mock
    private ExternalThreatIntelService externalIntelService;

    private QrScanService qrScanService;

    @BeforeEach
    void setUp() {
        lenient().when(externalIntelService.lookupUrlReputation(anyString()))
                .thenReturn(new ExternalThreatIntelService.ReputationResult("UNAVAILABLE", "Not configured", 0, false));
        UrlAnalysisService urlService = new UrlAnalysisService(externalIntelService);
        SmsAnalysisService smsService = new SmsAnalysisService(urlService);
        qrScanService = new QrScanService(urlService, smsService, new AppProperties());
    }

    private byte[] generateQrPng(String content) throws Exception {
        BitMatrix matrix = new QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, 260, 260);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        MatrixToImageWriter.writeToStream(matrix, "PNG", out);
        return out.toByteArray();
    }

    @Test
    void decodesAndScoresMaliciousPhishingQrCode() throws Exception {
        byte[] png = generateQrPng("http://verify-paypal-alert.login.xyz/signin");
        MockMultipartFile file = new MockMultipartFile("file", "trap.png", "image/png", png);

        var res = qrScanService.decodeAndAnalyze(file);
        assertThat(res.payloadType()).isEqualTo("URL");
        assertThat(res.extractedPayload()).isEqualTo("http://verify-paypal-alert.login.xyz/signin");
        assertThat(res.riskScore()).isGreaterThanOrEqualTo(60);
        assertThat(res.riskLevel()).isIn(RiskLevel.HIGH, RiskLevel.CRITICAL);
    }

    @Test
    void decodesUpiPaymentQrWithWarning() throws Exception {
        byte[] png = generateQrPng("upi://pay?pa=merchant@bank&pn=Store&am=1500");
        MockMultipartFile file = new MockMultipartFile("file", "pay.png", "image/png", png);

        var res = qrScanService.decodeAndAnalyze(file);
        assertThat(res.payloadType()).isEqualTo("UPI_PAYMENT");
        assertThat(res.indicators()).extracting("ruleCode").contains("QR_UPI_PAYMENT", "QR_UPI_FIXED_AMOUNT");
    }

    @Test
    void rejectsSpoofedNonImageFile() {
        MockMultipartFile fake = new MockMultipartFile("file", "shell.png", "image/png", "not-a-real-png-script".getBytes());
        assertThatThrownBy(() -> qrScanService.decodeAndAnalyze(fake))
                .hasMessageContaining("valid image");
    }
}
