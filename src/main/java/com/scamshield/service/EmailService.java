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
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();
    }

    public boolean isEmailOtpAvailable() {
        if (appProperties.getMail().isWebhookConfigured()) {
            return true;
        }
        if (appProperties.getMail().isBrevoConfigured()) {
            return !resolveFromAddress().isBlank();
        }
        return appProperties.getMail().isSmtpConfigured() && mailSenderProvider.getIfAvailable() != null;
    }

    public String getActiveTransport() {
        if (appProperties.getMail().isWebhookConfigured()) return "GMAIL_APPS_SCRIPT";
        if (appProperties.getMail().isBrevoConfigured()) return "BREVO_HTTPS";
        if (appProperties.getMail().isSmtpConfigured()) return "SMTP";
        return "NONE";
    }

    public void sendRegistrationOtp(String toEmail, String fullName, String otpCode, int expiryMinutes) {
        sendOtpEmail(toEmail, fullName, otpCode, expiryMinutes,
                "SCAMSHIELD Login Verification Code",
                "complete your sign-in to SCAMSHIELD");
    }

    public void sendPasswordResetOtp(String toEmail, String fullName, String otpCode, int expiryMinutes) {
        sendOtpEmail(toEmail, fullName, otpCode, expiryMinutes,
                "SCAMSHIELD Password Reset Code",
                "reset your SCAMSHIELD account password");
    }

    private void sendOtpEmail(String toEmail, String fullName, String otpCode, int expiryMinutes,
                              String subject, String purposePhrase) {
        if (!isEmailOtpAvailable()) {
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "EMAIL_NOT_CONFIGURED",
                    "Email OTP service is not configured yet (set BREVO_API_KEY + MAIL_FROM, or SMTP credentials).");
        }

        String fromAddr = resolveFromAddress();
        String safeName = escapeHtml(fullName == null || fullName.isBlank() ? "there" : fullName.trim());
        String textBody = "Hello " + (fullName == null || fullName.isBlank() ? "there" : fullName.trim())
                + ",\n\n"
                + "Your one-time verification code to " + purposePhrase + " is: " + otpCode + "\n\n"
                + "This code expires in " + expiryMinutes + " minutes.\n"
                + "If you did not request this code, you can safely ignore this email.\n\n"
                + "SCAMSHIELD Security\n";
        // Clean light transactional layout (better inbox deliverability than dark gradient/dashed cards)
        String htmlBody = """
                <!DOCTYPE html>
                <html lang="en">
                <head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"></head>
                <body style="margin:0;padding:24px;background-color:#f4f6f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#1e293b;">
                  <table role="presentation" width="100%%" cellspacing="0" cellpadding="0" style="max-width:520px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:10px;">
                    <tr>
                      <td style="padding:24px 28px 16px;border-bottom:1px solid #e2e8f0;">
                        <span style="font-size:16px;font-weight:700;letter-spacing:0.06em;color:#0f172a;">SCAMSHIELD</span>
                        <span style="font-size:12px;color:#64748b;margin-left:8px;">Account Verification</span>
                      </td>
                    </tr>
                    <tr>
                      <td style="padding:24px 28px;">
                        <p style="margin:0 0 12px;font-size:15px;line-height:1.5;color:#1e293b;">Hello %s,</p>
                        <p style="margin:0 0 18px;font-size:14px;line-height:1.55;color:#475569;">
                          Please use the verification code below to %s.
                        </p>
                        <div style="margin:0 0 18px;padding:14px 20px;background:#f8fafc;border:1px solid #cbd5e1;border-radius:8px;text-align:center;">
                          <span style="font-family:'SF Mono',Menlo,Consolas,monospace;font-size:28px;font-weight:700;letter-spacing:8px;color:#0f172a;">%s</span>
                        </div>
                        <p style="margin:0 0 12px;font-size:13px;line-height:1.5;color:#475569;">
                          This code expires in <strong>%d minutes</strong>. Please do not share it with anyone.
                        </p>
                        <p style="margin:16px 0 0;font-size:12px;line-height:1.5;color:#64748b;">
                          If you did not request this code, no action is needed and you can ignore this message.
                        </p>
                      </td>
                    </tr>
                    <tr>
                      <td style="padding:14px 28px;background:#f8fafc;border-top:1px solid #e2e8f0;font-size:11px;color:#64748b;">
                        SCAMSHIELD Security &middot; Think Before You Click.
                      </td>
                    </tr>
                  </table>
                </body>
                </html>
                """.formatted(safeName, escapeHtml(purposePhrase), otpCode, expiryMinutes);

        // 1. Prefer Google Apps Script webhook (HTTPS 443 via Google's own servers -> Primary Inbox, SPF/DKIM/DMARC pass!)
        if (appProperties.getMail().isWebhookConfigured()) {
            sendViaGmailWebhook(toEmail, subject, textBody, htmlBody);
            return;
        }
        // 2. Brevo HTTPS API (port 443) — works on Railway Trial/Free & Render Free where SMTP 587 is blocked
        if (appProperties.getMail().isBrevoConfigured()) {
            sendViaBrevoHttps(fromAddr, toEmail, fullName, subject, textBody, htmlBody);
            return;
        }
        // 3. Direct SMTP fallback
        sendViaSmtp(fromAddr, toEmail, subject, textBody, htmlBody);
    }

    private void sendViaGmailWebhook(String toEmail, String subject, String textBody, String htmlBody) {
        try {
            Map<String, Object> payload = Map.of(
                    "secret", appProperties.getMail().getWebhookSecret().trim(),
                    "to", toEmail,
                    "subject", subject,
                    "textBody", textBody,
                    "htmlBody", htmlBody,
                    "senderName", "SCAMSHIELD Security"
            );
            String json = objectMapper.writeValueAsString(payload);
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(appProperties.getMail().getWebhookUrl().trim()))
                    .timeout(Duration.ofSeconds(15))
                    .header("content-type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8))
                    .build();

            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            String body = resp.body() == null ? "" : resp.body();
            if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
                log.error("Gmail Apps Script webhook rejected OTP email to {} (HTTP {})", maskEmail(toEmail), resp.statusCode());
                throw new ApiException(HttpStatus.BAD_GATEWAY, "EMAIL_SEND_FAILED",
                        "Gmail Apps Script webhook failed (HTTP " + resp.statusCode() + "). Check GMAIL_WEBHOOK_URL deployment ('Anyone' access).");
            }
            if (!body.contains("\"ok\":true") && !body.contains("\"ok\": true")) {
                log.error("Gmail Apps Script returned unexpected response for {}: {}",
                        maskEmail(toEmail), body.length() > 200 ? body.substring(0, 200) : body);
                throw new ApiException(HttpStatus.BAD_GATEWAY, "EMAIL_SEND_FAILED",
                        "Gmail Apps Script returned an error. Verify GMAIL_WEBHOOK_SECRET and re-deploy with access set to 'Anyone'.");
            }
            log.info("OTP email dispatched via Google Apps Script to {}", maskEmail(toEmail));
        } catch (ApiException ex) {
            throw ex;
        } catch (Exception ex) {
            log.error("Failed to call Gmail Apps Script webhook for {}: {}", maskEmail(toEmail), ex.getMessage());
            throw new ApiException(HttpStatus.BAD_GATEWAY, "EMAIL_SEND_FAILED",
                    "Could not reach Gmail Apps Script webhook over HTTPS. Please retry in a moment.");
        }
    }

    private void sendViaBrevoHttps(String fromAddr, String toEmail, String toName,
                                   String subject, String textBody, String htmlBody) {
        try {
            Map<String, Object> payload = Map.of(
                    "sender", Map.of("name", "SCAMSHIELD Security", "email", fromAddr),
                    "replyTo", Map.of("name", "SCAMSHIELD Security", "email", fromAddr),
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
