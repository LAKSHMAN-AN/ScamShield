package com.scamshield.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.scamshield.config.AppProperties;
import com.scamshield.exception.ApiException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;

@Service
public class BrevoSmsService {

    private static final Logger log = LoggerFactory.getLogger(BrevoSmsService.class);
    private static final String BREVO_SMS_ENDPOINT = "https://api.brevo.com/v3/transactionalSMS/sms";

    private final AppProperties appProperties;
    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;

    public BrevoSmsService(AppProperties appProperties, ObjectMapper objectMapper) {
        this.appProperties = appProperties;
        this.objectMapper = objectMapper;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(8))
                .build();
    }

    public boolean isSmsOtpAvailable() {
        return appProperties.getSms().isConfigured(appProperties.getMail());
    }

    public String getSenderName() {
        String raw = appProperties.getSms().getSender();
        if (raw == null || raw.isBlank()) return "SCAMSHIELD";
        String clean = raw.replaceAll("[^A-Za-z0-9]", "");
        if (clean.isEmpty()) return "SCAMSHIELD";
        return clean.length() > 11 ? clean.substring(0, 11) : clean;
    }

    public void sendOtpSms(String e164Phone, String otpCode, int expiryMinutes) {
        if (!isSmsOtpAvailable()) {
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "SMS_NOT_CONFIGURED",
                    "Brevo SMS OTP is not enabled yet. Set BREVO_SMS_ENABLED=true (with Transactional SMS permission and SMS credits in Brevo).");
        }

        String apiKey = appProperties.getSms().resolveApiKey(appProperties.getMail());
        // Brevo transactionalSMS expects recipient digits without leading '+'
        String recipient = e164Phone.startsWith("+") ? e164Phone.substring(1) : e164Phone;
        String sender = getSenderName();
        String content = "Your SCAMSHIELD verification code is " + otpCode
                + ". Valid for " + expiryMinutes + " minutes. Do not share this OTP with anyone.";

        try {
            Map<String, Object> payload = Map.of(
                    "type", "transactional",
                    "sender", sender,
                    "recipient", recipient,
                    "content", content
            );
            String json = objectMapper.writeValueAsString(payload);
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(BREVO_SMS_ENDPOINT))
                    .timeout(Duration.ofSeconds(12))
                    .header("accept", "application/json")
                    .header("content-type", "application/json")
                    .header("api-key", apiKey)
                    .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8))
                    .build();

            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
                log.error("Brevo SMS API rejected OTP to {} (HTTP {}): {}", maskPhone(e164Phone), resp.statusCode(), resp.body());
                String brevoDetail = extractBrevoMessage(resp.body());
                String friendly = switch (resp.statusCode()) {
                    case 401, 403 -> "Brevo API key does not have 'Transactional SMS' permission enabled yet."
                            + (brevoDetail.isBlank() ? "" : " (" + brevoDetail + ")");
                    case 402 -> "Insufficient Brevo SMS credits. Please add SMS credits in your Brevo dashboard.";
                    default -> !brevoDetail.isBlank()
                            ? "Brevo SMS error (HTTP " + resp.statusCode() + "): " + brevoDetail
                            : "Brevo SMS gateway rejected the request (HTTP " + resp.statusCode() + "). Verify sender & phone number format.";
                };
                throw new ApiException(HttpStatus.BAD_GATEWAY, "SMS_SEND_FAILED", friendly);
            }
            log.info("SMS OTP dispatched via Brevo HTTPS to {}", maskPhone(e164Phone));
        } catch (ApiException ex) {
            throw ex;
        } catch (Exception ex) {
            log.error("Failed to send SMS OTP via Brevo to {}: {}", maskPhone(e164Phone), ex.getMessage());
            throw new ApiException(HttpStatus.BAD_GATEWAY, "SMS_SEND_FAILED",
                    "Could not reach Brevo SMS service over HTTPS. Please retry in a moment.");
        }
    }

    private String extractBrevoMessage(String body) {
        if (body == null || body.isBlank()) return "";
        try {
            var node = objectMapper.readTree(body);
            String msg = node.path("message").asText("").trim();
            if (msg.length() > 180) msg = msg.substring(0, 177) + "...";
            return msg;
        } catch (Exception ignored) {
            return "";
        }
    }

    private String maskPhone(String phone) {
        if (phone == null || phone.length() < 6) return "***";
        return phone.substring(0, 4) + "****" + phone.substring(phone.length() - 2);
    }
}
