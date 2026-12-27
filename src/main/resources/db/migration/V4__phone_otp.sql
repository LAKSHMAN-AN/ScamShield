-- SCAMSHIELD V4: Mobile Phone SMS OTP Support (Brevo Transactional SMS API)
-- Safe & non-destructive: preserves all existing users and scan records.

ALTER TABLE users
    ADD COLUMN phone_number VARCHAR(20) NULL UNIQUE AFTER email,
    ADD INDEX idx_users_phone (phone_number);

CREATE TABLE IF NOT EXISTS phone_otps (
    id              BIGINT AUTO_INCREMENT PRIMARY KEY,
    phone_number    VARCHAR(20)  NOT NULL,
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
    INDEX idx_phone_otps_phone (phone_number),
    INDEX idx_phone_otps_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
