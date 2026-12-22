package com.scamshield.service;

import com.google.zxing.*;
import com.google.zxing.client.j2se.BufferedImageLuminanceSource;
import com.google.zxing.common.HybridBinarizer;
import com.scamshield.config.AppProperties;
import com.scamshield.dto.scan.ThreatIndicatorDto;
import com.scamshield.entity.RiskLevel;
import com.scamshield.exception.ApiException;
import com.scamshield.util.FileValidator;
import com.scamshield.util.UrlSanitizer;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.util.*;

@Service
public class QrScanService {

    public record QrAnalysisResult(
            String extractedPayload,
            String payloadType,
            String extractedDomain,
            int riskScore,
            RiskLevel riskLevel,
            String threatCategory,
            String externalIntelStatus,
            String externalIntelSummary,
            String summaryExplanation,
            List<ThreatIndicatorDto> indicators,
            Map<String, Object> metadata
    ) {}

    private final UrlAnalysisService urlAnalysisService;
    private final SmsAnalysisService smsAnalysisService;
    private final AppProperties appProperties;

    public QrScanService(UrlAnalysisService urlAnalysisService,
                         SmsAnalysisService smsAnalysisService,
                         AppProperties appProperties) {
        this.urlAnalysisService = urlAnalysisService;
        this.smsAnalysisService = smsAnalysisService;
        this.appProperties = appProperties;
    }

    public QrAnalysisResult decodeAndAnalyze(MultipartFile file) {
        FileValidator.validateQrImage(file, appProperties.getUpload().getMaxQrBytes());

        byte[] bytes;
        try {
            bytes = file.getBytes();
        } catch (Exception ex) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "FILE_READ_ERROR", "Unable to read uploaded QR image.");
        }

        String payload = decodeQrBytes(bytes);
        return analyzePayload(payload, file.getOriginalFilename(), file.getSize());
    }

    public String decodeQrBytes(byte[] imageBytes) {
        try {
            BufferedImage image = ImageIO.read(new ByteArrayInputStream(imageBytes));
            if (image == null) {
                throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_IMAGE", "Uploaded file could not be decoded as a valid image.");
            }
            LuminanceSource source = new BufferedImageLuminanceSource(image);
            BinaryBitmap bitmap = new BinaryBitmap(new HybridBinarizer(source));
            Map<DecodeHintType, Object> hints = Map.of(
                    DecodeHintType.TRY_HARDER, Boolean.TRUE,
                    DecodeHintType.POSSIBLE_FORMATS, List.of(BarcodeFormat.QR_CODE, BarcodeFormat.DATA_MATRIX, BarcodeFormat.AZTEC)
            );
            Result result = new MultiFormatReader().decode(bitmap, hints);
            if (result == null || result.getText() == null || result.getText().isBlank()) {
                throw new ApiException(HttpStatus.UNPROCESSABLE_ENTITY, "QR_EMPTY", "QR code was detected but contains no readable text.");
            }
            return result.getText().trim();
        } catch (NotFoundException ex) {
            throw new ApiException(HttpStatus.UNPROCESSABLE_ENTITY, "QR_NOT_FOUND",
                    "No readable QR code was found in this image. Try uploading a sharper, well-lit image with clear contrast.");
        } catch (ApiException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "QR_DECODE_FAILED", "Could not process the QR code image.");
        }
    }

    public QrAnalysisResult analyzePayload(String payload, String fileName, long fileSizeBytes) {
        String lower = payload.toLowerCase();
        List<ThreatIndicatorDto> indicators = new ArrayList<>();
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("fileName", fileName == null ? "qr-image" : UrlSanitizer.preview(fileName, 120));
        metadata.put("fileSizeBytes", fileSizeBytes);
        metadata.put("safeOfflineDecode", true);
        metadata.put("neverVisitedDestination", true);

        // Case 1: URL payload
        if (lower.startsWith("http://") || lower.startsWith("https://") || lower.startsWith("www.")
                || lower.startsWith("javascript:") || lower.startsWith("data:")) {
            UrlAnalysisService.AnalysisResult ur = urlAnalysisService.analyze(payload);
            indicators.addAll(ur.indicators());
            metadata.put("payloadType", "URL");
            metadata.put("destinationDefanged", UrlSanitizer.defang(ur.normalizedUrl()));
            metadata.put("urlMetadata", ur.metadata());
            String summary = String.format(
                    "QR code decoded safely offline as a URL (%s). Heuristic risk score %d/100 (%s). SCAMSHIELD did NOT visit this destination.",
                    ur.domain().isBlank() ? "non-standard scheme" : ur.domain(), ur.riskScore(), ur.riskLevel().getLabel()
            );
            return new QrAnalysisResult(
                    payload, "URL", ur.domain(), ur.riskScore(), ur.riskLevel(),
                    ur.riskScore() >= 30 ? "QR Phishing (Quishing) — " + ur.threatCategory() : "QR URL — No Major Red Flags",
                    ur.externalIntelStatus(), ur.externalIntelSummary(), summary, indicators, metadata
            );
        }

        // Case 2: UPI Payment URI
        if (lower.startsWith("upi://")) {
            metadata.put("payloadType", "UPI_PAYMENT");
            int score = 36;
            indicators.add(new ThreatIndicatorDto("QR_UPI_PAYMENT", "Direct Payment Request (UPI)", "MEDIUM", 36,
                    UrlSanitizer.preview(payload, 100),
                    "This QR initiates a payment transfer. Remember: you NEVER need to scan a QR code or enter a UPI PIN to RECEIVE money.",
                    "PAYMENT_CAUTION"));
            if (lower.contains("&am=") || lower.contains("?am=")) {
                score += 18;
                indicators.add(new ThreatIndicatorDto("QR_UPI_FIXED_AMOUNT", "Pre-filled Payment Amount", "MEDIUM", 18,
                        "Fixed amount encoded",
                        "This QR pre-fills a payment amount. Always verify the exact merchant name and amount before authorizing.",
                        "PAYMENT_CAUTION"));
            }
            score = Math.min(100, score);
            RiskLevel rl = RiskLevel.fromScore(score);
            return new QrAnalysisResult(
                    payload, "UPI_PAYMENT", "upi://pay", score, rl,
                    "QR Payment Request (UPI)", "UNAVAILABLE", "Not applicable to UPI URIs.",
                    "QR code initiates a UPI payment request. Verify recipient name carefully; scanning a QR sends money rather than receiving it.",
                    indicators, metadata
            );
        }

        // Case 3: Wi-Fi Configuration QR
        if (lower.startsWith("wifi:")) {
            metadata.put("payloadType", "WIFI_CONFIG");
            int score = lower.contains("t:nopass") ? 42 : 18;
            indicators.add(new ThreatIndicatorDto("QR_WIFI_CONFIG", "Wi-Fi Auto-Connect Configuration",
                    score >= 30 ? "MEDIUM" : "LOW", score,
                    UrlSanitizer.preview(payload, 100),
                    lower.contains("t:nopass")
                            ? "This QR connects your device to an OPEN unencrypted Wi-Fi network where traffic could be intercepted."
                            : "Auto-joining an untrusted Wi-Fi network can expose your device to rogue access points.",
                    "NETWORK_CAUTION"));
            RiskLevel rl = RiskLevel.fromScore(score);
            return new QrAnalysisResult(
                    payload, "WIFI_CONFIG", "wifi", score, rl,
                    "Wi-Fi Network QR", "UNAVAILABLE", "Not applicable to Wi-Fi configs.",
                    "QR code contains Wi-Fi credentials. Confirm the network owner before connecting.",
                    indicators, metadata
            );
        }

        // Case 4: Phone / SMS / Email action QR
        if (lower.startsWith("tel:") || lower.startsWith("sms:") || lower.startsWith("smsto:") || lower.startsWith("mailto:") || lower.startsWith("matmsg:")) {
            metadata.put("payloadType", "ACTION_URI");
            int score = 22;
            indicators.add(new ThreatIndicatorDto("QR_ACTION_URI", "Device Action Shortcut", "LOW", 22,
                    UrlSanitizer.preview(payload, 100),
                    "This QR triggers a phone call, SMS draft, or email draft. Confirm the recipient number/address before sending anything.",
                    "DEVICE_ACTION"));
            return new QrAnalysisResult(
                    payload, "ACTION_URI", lower.split(":")[0], score, RiskLevel.fromScore(score),
                    "Device Action QR", "UNAVAILABLE", "Not applicable to action URIs.",
                    "QR code opens a device call/SMS/email action. Verify the target contact before proceeding.",
                    indicators, metadata
            );
        }

        // Case 5: Plain text (check for embedded URLs or scam language!)
        metadata.put("payloadType", "TEXT");
        List<String> embeddedUrls = UrlSanitizer.extractUrlsFromText(payload);
        if (!embeddedUrls.isEmpty()) {
            UrlAnalysisService.AnalysisResult ur = urlAnalysisService.analyze(embeddedUrls.get(0));
            indicators.addAll(ur.indicators());
            metadata.put("embeddedUrlsDefanged", embeddedUrls.stream().map(UrlSanitizer::defang).toList());
            return new QrAnalysisResult(
                    payload, "TEXT_WITH_URL", ur.domain(), ur.riskScore(), ur.riskLevel(),
                    ur.riskScore() >= 30 ? "QR Embedded Link — " + ur.threatCategory() : "QR Text with Link",
                    ur.externalIntelStatus(), ur.externalIntelSummary(),
                    "QR code contains text with an embedded URL (" + ur.domain() + "). Analyzed safely without visiting.",
                    indicators, metadata
            );
        }

        SmsAnalysisService.SmsAnalysisResult textResult = smsAnalysisService.analyze(payload, "QR-TEXT");
        indicators.addAll(textResult.indicators());
        return new QrAnalysisResult(
                payload, "TEXT", textResult.extractedDomain(), textResult.riskScore(), textResult.riskLevel(),
                textResult.riskScore() >= 30 ? "QR Text Scam — " + textResult.threatCategory() : "Plain Text QR",
                "UNAVAILABLE", "External reputation APIs apply to URLs only.",
                "QR code decoded offline as plain text. " + textResult.summaryExplanation(),
                indicators, metadata
        );
    }
}
