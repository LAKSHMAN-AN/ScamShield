-- SCAMSHIELD V3: Email OTP Verification for User Registration
-- Stores only BCrypt password hash and SHA-256 OTP hash (never plaintext secrets).

CREATE TABLE IF NOT EXISTS email_otps (
    id              BIGINT AUTO_INCREMENT PRIMARY KEY,
    email           VARCHAR(180) NOT NULL,
    full_name       VARCHAR(120) NOT NULL,
    organization    VARCHAR(150) NULL,
    password_hash   VARCHAR(100) NOT NULL,
    otp_hash        VARCHAR(64)  NOT NULL,
    expires_at      TIMESTAMP    NOT NULL,
    attempts        INT          NOT NULL DEFAULT 0,
    max_attempts    INT          NOT NULL DEFAULT 5,
    consumed        BOOLEAN      NOT NULL DEFAULT FALSE,
    last_sent_at    TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_at      TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_email_otps_email (email),
    INDEX idx_email_otps_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
