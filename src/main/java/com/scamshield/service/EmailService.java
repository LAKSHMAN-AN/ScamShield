package com.scamshield.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.scamshield.config.AppProperties;
import com.scamshield.exception.ApiException;
import jakarta.mail.internet.MimeMessage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.HttpStatus;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;

@Service
public class EmailService {

    private static final Logger log = LoggerFactory.getLogger(EmailService.class);
    private static final String BREVO_ENDPOINT = "https://api.brevo.com/v3/smtp/email";

    private final ObjectProvider<JavaMailSender> mailSenderProvider;
    private final AppProperties appProperties;
    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;

    public EmailService(ObjectProvider<JavaMailSender> mailSenderProvider,
                        AppProperties appProperties,
                        ObjectMapper objectMapper) {
        this.mailSenderProvider = mailSenderProvider;
        this.appProperties = appProperties;
        this.objectMapper = objectMapper;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(8))
                .build();
    }

    public boolean isEmailOtpAvailable() {
        if (appProperties.getMail().isBrevoConfigured()) {
            return !resolveFromAddress().isBlank();
        }
        return appProperties.getMail().isSmtpConfigured() && mailSenderProvider.getIfAvailable() != null;
    }

    public String getActiveTransport() {
        if (appProperties.getMail().isBrevoConfigured()) return "BREVO_HTTPS";
        if (appProperties.getMail().isSmtpConfigured()) return "SMTP";
        return "NONE";
    }

    public void sendRegistrationOtp(String toEmail, String fullName, String otpCode, int expiryMinutes) {
        if (!isEmailOtpAvailable()) {
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "EMAIL_NOT_CONFIGURED",
                    "Email OTP service is not configured yet (set BREVO_API_KEY + MAIL_FROM, or SMTP credentials).");
        }

        String fromAddr = resolveFromAddress();
        String safeName = escapeHtml(fullName == null ? "User" : fullName);
        String subject = "Your SCAMSHIELD Verification Code: " + otpCode;
        String textBody = "Hi " + (fullName == null ? "User" : fullName)
                + ",\n\nYour SCAMSHIELD verification OTP is: " + otpCode
                + "\nIt expires in " + expiryMinutes + " minutes.\nNever share this code with anyone.\n";
        String htmlBody = """
                <div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#050a16;padding:32px 16px;color:#e8eefc;">
                  <div style="max-width:480px;margin:0 auto;background:#0c1528;border:1px solid #1e3a5f;border-radius:16px;overflow:hidden;">
                    <div style="background:linear-gradient(120deg,#00c8ff,#2e7bff);padding:20px 24px;color:#031024;">
                      <div style="font-size:18px;font-weight:800;letter-spacing:0.1em;">SCAMSHIELD</div>
                      <div style="font-size:11px;font-weight:600;letter-spacing:0.12em;opacity:0.85;">EMAIL VERIFICATION CODE</div>
                    </div>
                    <div style="padding:28px 24px;">
                      <p style="margin:0 0 12px;font-size:15px;">Hi <strong>%s</strong>,</p>
                      <p style="margin:0 0 20px;font-size:14px;color:#91a2c4;line-height:1.5;">
                        Use the one-time verification code below to sign in to your SCAMSHIELD account.
                      </p>
                      <div style="background:#050a16;border:1px dashed #00e5ff;border-radius:12px;padding:18px;text-align:center;margin:0 0 20px;">
                        <span style="font-family:monospace;font-size:32px;font-weight:800;letter-spacing:10px;color:#00e5ff;">%s</span>
                      </div>
                      <p style="margin:0 0 10px;font-size:13px;color:#91a2c4;">
                        This code expires in <strong>%d minutes</strong>. Never share this OTP with anyone.
                      </p>
                      <p style="margin:18px 0 0;font-size:11px;color:#62749a;border-top:1px solid #1e3a5f;padding-top:14px;">
                        If you didn't request this verification code, you can safely ignore this email.<br/>
                        Think Before You Click. Stay One Step Ahead.
                      </p>
                    </div>
                  </div>
                </div>
                """.formatted(safeName, otpCode, expiryMinutes);

        // Prefer HTTPS API (Brevo port 443) — works on Railway Trial/Free & Render Free where SMTP 587 is blocked!
        if (appProperties.getMail().isBrevoConfigured()) {
            sendViaBrevoHttps(fromAddr, toEmail, fullName, subject, textBody, htmlBody);
            return;
        }
        sendViaSmtp(fromAddr, toEmail, subject, textBody, htmlBody);
    }

    private void sendViaBrevoHttps(String fromAddr, String toEmail, String toName,
                                   String subject, String textBody, String htmlBody) {
        try {
            Map<String, Object> payload = Map.of(
                    "sender", Map.of("name", "SCAMSHIELD Security", "email", fromAddr),
                    "to", List.of(Map.of("email", toEmail, "name", (toName == null || toName.isBlank()) ? toEmail : toName)),
                    "subject", subject,
                    "textContent", textBody,
                    "htmlContent", htmlBody
            );
            String json = objectMapper.writeValueAsString(payload);
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(BREVO_ENDPOINT))
                    .timeout(Duration.ofSeconds(12))
                    .header("accept", "application/json")
                    .header("content-type", "application/json")
                    .header("api-key", appProperties.getMail().getBrevoApiKey().trim())
                    .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8))
                    .build();

            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
                log.error("Brevo HTTPS API rejected OTP email to {} (HTTP {}): {}",
                        maskEmail(toEmail), resp.statusCode(), resp.body());
                throw new ApiException(HttpStatus.BAD_GATEWAY, "EMAIL_SEND_FAILED",
                        "Email provider rejected the request (HTTP " + resp.statusCode() + "). Verify BREVO_API_KEY and verified sender MAIL_FROM.");
            }
            log.info("Registration/Login OTP email dispatched via Brevo HTTPS to {}", maskEmail(toEmail));
        } catch (ApiException ex) {
            throw ex;
        } catch (Exception ex) {
            log.error("Failed to send OTP via Brevo HTTPS to {}: {}", maskEmail(toEmail), ex.getMessage());
            throw new ApiException(HttpStatus.BAD_GATEWAY, "EMAIL_SEND_FAILED",
                    "Could not reach email service over HTTPS. Please retry in a moment.");
        }
    }

    private void sendViaSmtp(String fromAddr, String toEmail, String subject, String textBody, String htmlBody) {
        JavaMailSender sender = mailSenderProvider.getIfAvailable();
        try {
            MimeMessage msg = sender.createMimeMessage();
            MimeMessageHelper helper = new MimeMessageHelper(msg, true, "UTF-8");
            helper.setFrom(fromAddr, "SCAMSHIELD Security");
            helper.setTo(toEmail);
            helper.setSubject(subject);
            helper.setText(textBody, htmlBody);
            sender.send(msg);
            log.info("Registration/Login OTP email dispatched via SMTP to {}", maskEmail(toEmail));
        } catch (Exception ex) {
            log.error("Failed to send OTP email via SMTP to {}: {}", maskEmail(toEmail), ex.getMessage());
            throw new ApiException(HttpStatus.BAD_GATEWAY, "EMAIL_SEND_FAILED",
                    "Could not deliver OTP email via SMTP. If your cloud host blocks outbound SMTP port 587, configure BREVO_API_KEY for HTTPS delivery.");
        }
    }

    private String resolveFromAddress() {
        String fromAddr = appProperties.getMail().getFrom();
        if (fromAddr != null && !fromAddr.isBlank()) return fromAddr.trim();
        String user = appProperties.getMail().getUsername();
        return user == null ? "" : user.trim();
    }

    private String maskEmail(String email) {
        if (email == null || !email.contains("@")) return "***";
        int at = email.indexOf('@');
        if (at <= 2) return "***" + email.substring(at);
        return email.substring(0, 2) + "***" + email.substring(at);
    }

    private String escapeHtml(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;").replace("'", "&#39;");
    }
}
