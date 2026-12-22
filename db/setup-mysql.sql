-- SCAMSHIELD Database Setup Script (macOS / MySQL 8+ / 9+)
-- Run as MySQL root only once when initially provisioning your local machine:
--   mysql -u root < db/setup-mysql.sql
-- Replace CHANGE_ME_STRONG_DB_PASSWORD with your chosen password matching .env!

CREATE DATABASE IF NOT EXISTS scamshield_db
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

-- Create a dedicated least-privilege application account (recommended over using root)
CREATE USER IF NOT EXISTS 'scamshield_user'@'127.0.0.1' IDENTIFIED BY 'CHANGE_ME_STRONG_DB_PASSWORD';
CREATE USER IF NOT EXISTS 'scamshield_user'@'localhost' IDENTIFIED BY 'CHANGE_ME_STRONG_DB_PASSWORD';

GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, DROP, REFERENCES
    ON scamshield_db.* TO 'scamshield_user'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, DROP, REFERENCES
    ON scamshield_db.* TO 'scamshield_user'@'localhost';

FLUSH PRIVILEGES;

SELECT 'SCAMSHIELD database scamshield_db is ready.' AS status;
