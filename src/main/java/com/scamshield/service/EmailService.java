package com.scamshield.service;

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

@Service
public class EmailService {

    private static final Logger log = LoggerFactory.getLogger(EmailService.class);

    private final ObjectProvider<JavaMailSender> mailSenderProvider;
    private final AppProperties appProperties;

    public EmailService(ObjectProvider<JavaMailSender> mailSenderProvider, AppProperties appProperties) {
        this.mailSenderProvider = mailSenderProvider;
        this.appProperties = appProperties;
    }

    public boolean isEmailOtpAvailable() {
        return appProperties.getMail().isConfigured() && mailSenderProvider.getIfAvailable() != null;
    }

    public void sendRegistrationOtp(String toEmail, String fullName, String otpCode, int expiryMinutes) {
        if (!isEmailOtpAvailable()) {
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "EMAIL_NOT_CONFIGURED",
                    "Email OTP service is not configured on this server yet (missing MAIL_USERNAME / MAIL_PASSWORD).");
        }

        JavaMailSender sender = mailSenderProvider.getIfAvailable();
        String fromAddr = appProperties.getMail().getFrom();
        if (fromAddr == null || fromAddr.isBlank()) {
            fromAddr = appProperties.getMail().getUsername();
        }

        String safeName = escapeHtml(fullName == null ? "User" : fullName);
        String html = """
                <div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#050a16;padding:32px 16px;color:#e8eefc;">
                  <div style="max-width:480px;margin:0 auto;background:#0c1528;border:1px solid #1e3a5f;border-radius:16px;overflow:hidden;">
                    <div style="background:linear-gradient(120deg,#00c8ff,#2e7bff);padding:20px 24px;color:#031024;">
                      <div style="font-size:18px;font-weight:800;letter-spacing:0.1em;">SCAMSHIELD</div>
                      <div style="font-size:11px;font-weight:600;letter-spacing:0.12em;opacity:0.85;">EMAIL VERIFICATION CODE</div>
                    </div>
                    <div style="padding:28px 24px;">
                      <p style="margin:0 0 12px;font-size:15px;">Hi <strong>%s</strong>,</p>
                      <p style="margin:0 0 20px;font-size:14px;color:#91a2c4;line-height:1.5;">
                        Use the one-time verification code below to finish creating your SCAMSHIELD account.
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

        try {
            MimeMessage msg = sender.createMimeMessage();
            MimeMessageHelper helper = new MimeMessageHelper(msg, true, "UTF-8");
            helper.setFrom(fromAddr, "SCAMSHIELD Security");
            helper.setTo(toEmail);
            helper.setSubject("Your SCAMSHIELD Verification Code: " + otpCode);
            helper.setText("Hi " + fullName + ",\n\nYour SCAMSHIELD verification OTP is: " + otpCode
                    + "\nIt expires in " + expiryMinutes + " minutes.\nNever share this code with anyone.\n", html);
            sender.send(msg);
            log.info("Registration OTP email dispatched to {}", maskEmail(toEmail));
        } catch (Exception ex) {
            log.error("Failed to send OTP email to {}: {}", maskEmail(toEmail), ex.getMessage());
            throw new ApiException(HttpStatus.BAD_GATEWAY, "EMAIL_SEND_FAILED",
                    "Could not deliver OTP email right now. Please check the email address or SMTP settings and retry.");
        }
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
