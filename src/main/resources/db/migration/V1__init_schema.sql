-- SCAMSHIELD V1 Initial Database Schema
-- Compatible with MySQL 8.0+ / 9.x

CREATE TABLE IF NOT EXISTS roles (
    id          BIGINT AUTO_INCREMENT PRIMARY KEY,
    name        VARCHAR(40)  NOT NULL UNIQUE,
    description VARCHAR(255) NOT NULL,
    created_at  TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS users (
    id               BIGINT AUTO_INCREMENT PRIMARY KEY,
    full_name        VARCHAR(120) NOT NULL,
    email            VARCHAR(180) NOT NULL UNIQUE,
    password_hash    VARCHAR(100) NOT NULL,
    organization     VARCHAR(150) NULL,
    role_id          BIGINT       NOT NULL,
    enabled          BOOLEAN      NOT NULL DEFAULT TRUE,
    account_locked   BOOLEAN      NOT NULL DEFAULT FALSE,
    last_login_at    TIMESTAMP    NULL,
    created_at       TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at       TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT fk_users_role FOREIGN KEY (role_id) REFERENCES roles(id),
    INDEX idx_users_email (email),
    INDEX idx_users_role (role_id),
    INDEX idx_users_created_at (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS scans (
    id                      BIGINT AUTO_INCREMENT PRIMARY KEY,
    scan_reference          VARCHAR(32)   NOT NULL UNIQUE,
    user_id                 BIGINT        NOT NULL,
    scan_type               VARCHAR(20)   NOT NULL,
    target_preview          VARCHAR(512)  NOT NULL,
    target_content          TEXT          NOT NULL,
    extracted_domain        VARCHAR(255)  NULL,
    extracted_payload       TEXT          NULL,
    risk_score              INT           NOT NULL,
    risk_level              VARCHAR(20)   NOT NULL,
    threat_category         VARCHAR(80)   NOT NULL,
    detection_source        VARCHAR(120)  NOT NULL DEFAULT 'LOCAL_HEURISTIC_ENGINE',
    external_intel_status   VARCHAR(80)   NOT NULL DEFAULT 'UNAVAILABLE',
    external_intel_summary  TEXT          NULL,
    summary_explanation     TEXT          NOT NULL,
    why_what_detected       TEXT          NOT NULL,
    why_is_dangerous        TEXT          NOT NULL,
    why_user_affected       TEXT          NOT NULL,
    why_what_to_do          TEXT          NOT NULL,
    why_how_to_avoid        TEXT          NOT NULL,
    recommended_action      TEXT          NOT NULL,
    metadata_json           TEXT          NULL,
    created_at              TIMESTAMP     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_scans_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_scans_user_created (user_id, created_at),
    INDEX idx_scans_type (scan_type),
    INDEX idx_scans_risk_level (risk_level),
    INDEX idx_scans_category (threat_category),
    INDEX idx_scans_domain (extracted_domain),
    INDEX idx_scans_created_at (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS threat_indicators (
    id              BIGINT AUTO_INCREMENT PRIMARY KEY,
    scan_id         BIGINT       NOT NULL,
    rule_code       VARCHAR(60)  NOT NULL,
    title           VARCHAR(150) NOT NULL,
    severity        VARCHAR(20)  NOT NULL,
    score_impact    INT          NOT NULL DEFAULT 0,
    matched_value   VARCHAR(500) NULL,
    explanation     TEXT         NOT NULL,
    category        VARCHAR(60)  NOT NULL,
    created_at      TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_indicators_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE,
    INDEX idx_indicators_scan (scan_id),
    INDEX idx_indicators_severity (severity),
    INDEX idx_indicators_rule (rule_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS scan_reports (
    id                BIGINT AUTO_INCREMENT PRIMARY KEY,
    report_reference  VARCHAR(36)  NOT NULL UNIQUE,
    scan_id           BIGINT       NOT NULL,
    user_id           BIGINT       NOT NULL,
    file_name         VARCHAR(180) NOT NULL,
    file_size_bytes   BIGINT       NOT NULL DEFAULT 0,
    download_count    INT          NOT NULL DEFAULT 0,
    generated_at      TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_reports_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE,
    CONSTRAINT fk_reports_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_reports_user (user_id),
    INDEX idx_reports_scan (scan_id),
    INDEX idx_reports_generated (generated_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS audit_logs (
    id              BIGINT AUTO_INCREMENT PRIMARY KEY,
    actor_user_id   BIGINT       NULL,
    actor_email     VARCHAR(180) NULL,
    action          VARCHAR(80)  NOT NULL,
    resource_type   VARCHAR(60)  NULL,
    resource_id     VARCHAR(80)  NULL,
    client_ip       VARCHAR(64)  NULL,
    status          VARCHAR(20)  NOT NULL DEFAULT 'SUCCESS',
    details         VARCHAR(500) NULL,
    created_at      TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_audit_actor FOREIGN KEY (actor_user_id) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_audit_action (action),
    INDEX idx_audit_actor (actor_user_id),
    INDEX idx_audit_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
