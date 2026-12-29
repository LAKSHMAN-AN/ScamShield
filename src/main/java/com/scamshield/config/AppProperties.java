package com.scamshield.config;

import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "app")
public class AppProperties {

    private String name = "SCAMSHIELD";
    private String tagline = "Think Before You Click. Stay One Step Ahead.";
    private String version = "1.0.0";
    private String baseUrl = "http://localhost:8088";
    private String corsOrigins = "http://localhost:8088,http://127.0.0.1:8088";
    private Jwt jwt = new Jwt();
    private Bootstrap bootstrap = new Bootstrap();
    private Intel intel = new Intel();
    private Upload upload = new Upload();
    private RateLimit rateLimit = new RateLimit();
    private Mail mail = new Mail();
    private Sms sms = new Sms();
    private Firebase firebase = new Firebase();

    public static class Firebase {
        private boolean enabled = true;
        private String apiKey = "";
        private String projectId = "";
        private String authDomain = "";
        private String appId = "";
        private long maxAuthAgeSeconds = 900L;

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public String getApiKey() { return apiKey; }
        public void setApiKey(String apiKey) { this.apiKey = apiKey; }
        public String getProjectId() { return projectId; }
        public void setProjectId(String projectId) { this.projectId = projectId; }
        public String getAuthDomain() { return authDomain; }
        public void setAuthDomain(String authDomain) { this.authDomain = authDomain; }
        public String getAppId() { return appId; }
        public void setAppId(String appId) { this.appId = appId; }
        public long getMaxAuthAgeSeconds() { return maxAuthAgeSeconds; }
        public void setMaxAuthAgeSeconds(long maxAuthAgeSeconds) { this.maxAuthAgeSeconds = maxAuthAgeSeconds; }

        public String resolvedAuthDomain() {
            if (authDomain != null && !authDomain.isBlank() && !authDomain.contains("CHANGE_ME")) {
                return authDomain.trim();
            }
            if (projectId != null && !projectId.isBlank()) {
                return projectId.trim() + ".firebaseapp.com";
            }
            return "";
        }

        public boolean isConfigured() {
            return enabled
                    && apiKey != null && !apiKey.isBlank() && !apiKey.contains("CHANGE_ME")
                    && projectId != null && !projectId.isBlank() && !projectId.contains("CHANGE_ME");
        }

        public Map<String, String> publicClientConfig() {
            Map<String, String> cfg = new LinkedHashMap<>();
            if (!isConfigured()) return cfg;
            cfg.put("apiKey", apiKey.trim());
            cfg.put("authDomain", resolvedAuthDomain());
            cfg.put("projectId", projectId.trim());
            if (appId != null && !appId.isBlank() && !appId.contains("CHANGE_ME")) {
                cfg.put("appId", appId.trim());
            }
            return cfg;
        }
    }

    public static class Sms {
        private boolean enabled = false;
        private String brevoApiKey = "";
        private String sender = "SCAMSHIELD";
        private String defaultCountryCode = "+91";

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public String getBrevoApiKey() { return brevoApiKey; }
        public void setBrevoApiKey(String brevoApiKey) { this.brevoApiKey = brevoApiKey; }
        public String getSender() { return sender; }
        public void setSender(String sender) { this.sender = sender; }
        public String getDefaultCountryCode() { return defaultCountryCode; }
        public void setDefaultCountryCode(String defaultCountryCode) { this.defaultCountryCode = defaultCountryCode; }

        public String resolveApiKey(Mail mailConfig) {
            if (brevoApiKey != null && !brevoApiKey.isBlank() && !brevoApiKey.contains("CHANGE_ME")) {
                return brevoApiKey.trim();
            }
            if (mailConfig != null && mailConfig.isBrevoConfigured()) {
                return mailConfig.getBrevoApiKey().trim();
            }
            return "";
        }

        public boolean isConfigured(Mail mailConfig) {
            String key = resolveApiKey(mailConfig);
            return !key.isBlank() && (enabled || (brevoApiKey != null && !brevoApiKey.isBlank()));
        }
    }

    public static class Mail {
        private String host = "smtp.gmail.com";
        private int port = 587;
        private String username = "";
        private String password = "";
        private String from = "";
        private String brevoApiKey = "";
        private String webhookUrl = "";
        private String webhookSecret = "";
        private int otpExpiryMinutes = 10;
        private int otpResendCooldownSeconds = 60;
        private int otpMaxAttempts = 5;

        public String getHost() { return host; }
        public void setHost(String host) { this.host = host; }
        public int getPort() { return port; }
        public void setPort(int port) { this.port = port; }
        public String getUsername() { return username; }
        public void setUsername(String username) { this.username = username; }
        public String getPassword() { return password; }
        public void setPassword(String password) { this.password = password; }
        public String getFrom() { return from; }
        public void setFrom(String from) { this.from = from; }
        public String getBrevoApiKey() { return brevoApiKey; }
        public void setBrevoApiKey(String brevoApiKey) { this.brevoApiKey = brevoApiKey; }
        public String getWebhookUrl() { return webhookUrl; }
        public void setWebhookUrl(String webhookUrl) { this.webhookUrl = webhookUrl; }
        public String getWebhookSecret() { return webhookSecret; }
        public void setWebhookSecret(String webhookSecret) { this.webhookSecret = webhookSecret; }
        public int getOtpExpiryMinutes() { return otpExpiryMinutes; }
        public void setOtpExpiryMinutes(int otpExpiryMinutes) { this.otpExpiryMinutes = otpExpiryMinutes; }
        public int getOtpResendCooldownSeconds() { return otpResendCooldownSeconds; }
        public void setOtpResendCooldownSeconds(int otpResendCooldownSeconds) { this.otpResendCooldownSeconds = otpResendCooldownSeconds; }
        public int getOtpMaxAttempts() { return otpMaxAttempts; }
        public void setOtpMaxAttempts(int otpMaxAttempts) { this.otpMaxAttempts = otpMaxAttempts; }

        public boolean isWebhookConfigured() {
            return webhookUrl != null && webhookUrl.trim().startsWith("https://")
                    && webhookSecret != null && !webhookSecret.isBlank()
                    && !webhookSecret.contains("CHANGE_ME");
        }

        public boolean isBrevoConfigured() {
            return brevoApiKey != null && !brevoApiKey.isBlank() && !brevoApiKey.contains("CHANGE_ME");
        }

        public boolean isSmtpConfigured() {
            return username != null && !username.isBlank()
                    && password != null && !password.isBlank()
                    && !password.contains("CHANGE_ME");
        }

        public boolean isConfigured() {
            return isWebhookConfigured() || isBrevoConfigured() || isSmtpConfigured();
        }
    }

    public static class Jwt {
        private String secret = "";
        private long expirationMs = 86400000L;
        public String getSecret() { return secret; }
        public void setSecret(String secret) { this.secret = secret; }
        public long getExpirationMs() { return expirationMs; }
        public void setExpirationMs(long expirationMs) { this.expirationMs = expirationMs; }
    }

    public static class Bootstrap {
        private String adminName = "";
        private String adminEmail = "";
        private String adminPassword = "";
        private String setupToken = "";
        public String getAdminName() { return adminName; }
        public void setAdminName(String adminName) { this.adminName = adminName; }
        public String getAdminEmail() { return adminEmail; }
        public void setAdminEmail(String adminEmail) { this.adminEmail = adminEmail; }
        public String getAdminPassword() { return adminPassword; }
        public void setAdminPassword(String adminPassword) { this.adminPassword = adminPassword; }
        public String getSetupToken() { return setupToken; }
        public void setSetupToken(String setupToken) { this.setupToken = setupToken; }
    }

    public static class Intel {
        private String virustotalApiKey = "";
        private String googleSafeBrowsingApiKey = "";
        private int timeoutMs = 4500;
        public String getVirustotalApiKey() { return virustotalApiKey; }
        public void setVirustotalApiKey(String virustotalApiKey) { this.virustotalApiKey = virustotalApiKey; }
        public String getGoogleSafeBrowsingApiKey() { return googleSafeBrowsingApiKey; }
        public void setGoogleSafeBrowsingApiKey(String googleSafeBrowsingApiKey) { this.googleSafeBrowsingApiKey = googleSafeBrowsingApiKey; }
        public int getTimeoutMs() { return timeoutMs; }
        public void setTimeoutMs(int timeoutMs) { this.timeoutMs = timeoutMs; }
    }

    public static class Upload {
        private long maxQrBytes = 5242880L;
        public long getMaxQrBytes() { return maxQrBytes; }
        public void setMaxQrBytes(long maxQrBytes) { this.maxQrBytes = maxQrBytes; }
    }

    public static class RateLimit {
        private int authPerMinute = 30;
        private int scanPerMinute = 60;
        private int generalPerMinute = 240;
        public int getAuthPerMinute() { return authPerMinute; }
        public void setAuthPerMinute(int authPerMinute) { this.authPerMinute = authPerMinute; }
        public int getScanPerMinute() { return scanPerMinute; }
        public void setScanPerMinute(int scanPerMinute) { this.scanPerMinute = scanPerMinute; }
        public int getGeneralPerMinute() { return generalPerMinute; }
        public void setGeneralPerMinute(int generalPerMinute) { this.generalPerMinute = generalPerMinute; }
    }

    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getTagline() { return tagline; }
    public void setTagline(String tagline) { this.tagline = tagline; }
    public String getVersion() { return version; }
    public void setVersion(String version) { this.version = version; }
    public String getBaseUrl() { return baseUrl; }
    public void setBaseUrl(String baseUrl) { this.baseUrl = baseUrl; }
    public String getCorsOrigins() { return corsOrigins; }
    public void setCorsOrigins(String corsOrigins) { this.corsOrigins = corsOrigins; }
    public Jwt getJwt() { return jwt; }
    public void setJwt(Jwt jwt) { this.jwt = jwt; }
    public Bootstrap getBootstrap() { return bootstrap; }
    public void setBootstrap(Bootstrap bootstrap) { this.bootstrap = bootstrap; }
    public Intel getIntel() { return intel; }
    public void setIntel(Intel intel) { this.intel = intel; }
    public Upload getUpload() { return upload; }
    public void setUpload(Upload upload) { this.upload = upload; }
    public RateLimit getRateLimit() { return rateLimit; }
    public void setRateLimit(RateLimit rateLimit) { this.rateLimit = rateLimit; }
    public Mail getMail() { return mail; }
    public void setMail(Mail mail) { this.mail = mail; }
    public Sms getSms() { return sms; }
    public void setSms(Sms sms) { this.sms = sms; }
    public Firebase getFirebase() { return firebase; }
    public void setFirebase(Firebase firebase) { this.firebase = firebase; }
}
