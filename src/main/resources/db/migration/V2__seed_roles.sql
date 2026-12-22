-- SCAMSHIELD V2 Baseline Reference Data
-- Safe & idempotent: never overwrites or deletes existing records.

INSERT IGNORE INTO roles (name, description) VALUES
    ('ROLE_USER',  'Standard SCAMSHIELD user with access to scanners, personal dashboard, history, and PDF reports'),
    ('ROLE_ADMIN', 'SCAMSHIELD administrator with user management, global threat telemetry, and audit log access');
