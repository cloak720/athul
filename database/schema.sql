-- =====================================================================
-- SENTINEL - Login Activity & Intrusion Detection System
-- MySQL 8 schema
--
-- The initializer (python -m database.initialize_db) runs this file
-- automatically. It can also be run by hand in MySQL Workbench or:
--   mysql -u root -p < database/schema.sql
-- =====================================================================

CREATE DATABASE IF NOT EXISTS sentinel_db
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE sentinel_db;

-- ---------------------------------------------------------------------
-- Application users (administrators and security analysts).
-- Only bcrypt hashes are stored, never plain-text passwords.
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    user_id             INT UNSIGNED     NOT NULL AUTO_INCREMENT,
    username            VARCHAR(50)      NOT NULL,
    email               VARCHAR(255)     NOT NULL,
    full_name           VARCHAR(100)     NOT NULL,
    password_hash       VARCHAR(255)     NOT NULL,
    role                ENUM('ADMIN','ANALYST') NOT NULL DEFAULT 'ANALYST',
    is_active           TINYINT(1)       NOT NULL DEFAULT 1,
    last_login_at       DATETIME         NULL,
    password_changed_at DATETIME         NULL,
    created_by          INT UNSIGNED     NULL,
    created_at          DATETIME         NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME         NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id),
    UNIQUE KEY uq_users_username (username),
    UNIQUE KEY uq_users_email (email),
    KEY idx_users_role (role),
    CONSTRAINT fk_users_created_by FOREIGN KEY (created_by)
        REFERENCES users (user_id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------
-- Detection rule configuration. Thresholds are editable from the
-- Administration page; the engine reads them on every run.
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS detection_rules (
    rule_id             VARCHAR(10)      NOT NULL,
    rule_name           VARCHAR(100)     NOT NULL,
    description         VARCHAR(500)     NOT NULL,
    severity            ENUM('CRITICAL','HIGH','MEDIUM','LOW') NOT NULL,
    threshold           INT UNSIGNED     NOT NULL,
    window_seconds      INT UNSIGNED     NOT NULL,
    secondary_threshold INT UNSIGNED     NULL,
    is_enabled          TINYINT(1)       NOT NULL DEFAULT 1,
    updated_by          INT UNSIGNED     NULL,
    updated_at          DATETIME         NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (rule_id),
    CONSTRAINT fk_rules_updated_by FOREIGN KEY (updated_by)
        REFERENCES users (user_id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------
-- Every authentication attempt, real or simulated.
-- username is kept as typed so attempts against unknown accounts are
-- still recorded; user_id is filled when the account exists.
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS login_activity (
    event_id            BIGINT UNSIGNED  NOT NULL AUTO_INCREMENT,
    user_id             INT UNSIGNED     NULL,
    username            VARCHAR(100)     NOT NULL,
    ip_address          VARCHAR(45)      NOT NULL,
    event_time          DATETIME(3)      NOT NULL,
    status              ENUM('SUCCESS','FAILED') NOT NULL,
    event_type          ENUM('LOGIN_SUCCESS','INVALID_USERNAME','INVALID_PASSWORD','ACCOUNT_DISABLED') NOT NULL,
    failure_reason      VARCHAR(255)     NULL,
    user_agent          VARCHAR(500)     NULL,
    risk_level          ENUM('LOW','MEDIUM','HIGH','CRITICAL') NOT NULL DEFAULT 'LOW',
    detection_status    ENUM('PENDING','CLEAN','FLAGGED') NOT NULL DEFAULT 'PENDING',
    is_simulated        TINYINT(1)       NOT NULL DEFAULT 0,
    created_at          DATETIME         NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (event_id),
    KEY idx_login_time (event_time),
    KEY idx_login_ip_time (ip_address, event_time),
    KEY idx_login_user_time (username, event_time),
    KEY idx_login_status_time (status, event_time),
    KEY idx_login_detection (detection_status),
    KEY idx_login_simulated (is_simulated),
    CONSTRAINT fk_login_user FOREIGN KEY (user_id)
        REFERENCES users (user_id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------
-- Alerts raised by the detection engine.
-- dedup_key identifies the pattern (rule + IP or account) so that a
-- continuing attack updates one open alert instead of creating many.
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS security_alerts (
    alert_id            INT UNSIGNED     NOT NULL AUTO_INCREMENT,
    rule_id             VARCHAR(10)      NOT NULL,
    title               VARCHAR(200)     NOT NULL,
    severity            ENUM('CRITICAL','HIGH','MEDIUM','LOW') NOT NULL,
    status              ENUM('NEW','INVESTIGATING','RESOLVED','FALSE_POSITIVE') NOT NULL DEFAULT 'NEW',
    source_ip           VARCHAR(45)      NULL,
    affected_usernames  VARCHAR(1000)    NULL,
    description         TEXT             NOT NULL,
    event_count         INT UNSIGNED     NOT NULL DEFAULT 0,
    window_start        DATETIME(3)      NOT NULL,
    window_end          DATETIME(3)      NOT NULL,
    dedup_key           VARCHAR(255)     NOT NULL,
    involves_simulated  TINYINT(1)       NOT NULL DEFAULT 0,
    detected_at         DATETIME         NOT NULL,
    last_updated_by     INT UNSIGNED     NULL,
    updated_at          DATETIME         NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (alert_id),
    KEY idx_alert_status (status),
    KEY idx_alert_severity (severity),
    KEY idx_alert_detected (detected_at),
    KEY idx_alert_dedup (dedup_key, status),
    KEY idx_alert_source_ip (source_ip),
    KEY idx_alert_rule (rule_id),
    CONSTRAINT fk_alert_rule FOREIGN KEY (rule_id)
        REFERENCES detection_rules (rule_id) ON UPDATE CASCADE,
    CONSTRAINT fk_alert_updated_by FOREIGN KEY (last_updated_by)
        REFERENCES users (user_id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------
-- Which authentication events contributed to which alert (many-to-many).
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS alert_events (
    alert_id            INT UNSIGNED     NOT NULL,
    event_id            BIGINT UNSIGNED  NOT NULL,
    PRIMARY KEY (alert_id, event_id),
    KEY idx_alert_events_event (event_id),
    CONSTRAINT fk_alert_events_alert FOREIGN KEY (alert_id)
        REFERENCES security_alerts (alert_id) ON DELETE CASCADE,
    CONSTRAINT fk_alert_events_event FOREIGN KEY (event_id)
        REFERENCES login_activity (event_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------
-- Investigation trail: every status change or note on an alert.
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS alert_investigations (
    investigation_id    INT UNSIGNED     NOT NULL AUTO_INCREMENT,
    alert_id            INT UNSIGNED     NOT NULL,
    user_id             INT UNSIGNED     NULL,
    previous_status     ENUM('NEW','INVESTIGATING','RESOLVED','FALSE_POSITIVE') NOT NULL,
    new_status          ENUM('NEW','INVESTIGATING','RESOLVED','FALSE_POSITIVE') NOT NULL,
    note                TEXT             NULL,
    created_at          DATETIME         NOT NULL,
    PRIMARY KEY (investigation_id),
    KEY idx_investigation_alert (alert_id, created_at),
    CONSTRAINT fk_investigation_alert FOREIGN KEY (alert_id)
        REFERENCES security_alerts (alert_id) ON DELETE CASCADE,
    CONSTRAINT fk_investigation_user FOREIGN KEY (user_id)
        REFERENCES users (user_id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------
-- Password reset tokens. Only the SHA-256 hash of a token is stored.
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS password_reset_tokens (
    token_id            INT UNSIGNED     NOT NULL AUTO_INCREMENT,
    user_id             INT UNSIGNED     NOT NULL,
    token_hash          CHAR(64)         NOT NULL,
    expires_at          DATETIME         NOT NULL,
    used_at             DATETIME         NULL,
    requested_ip        VARCHAR(45)      NULL,
    created_at          DATETIME         NOT NULL,
    PRIMARY KEY (token_id),
    UNIQUE KEY uq_reset_token_hash (token_hash),
    KEY idx_reset_user (user_id, created_at),
    CONSTRAINT fk_reset_user FOREIGN KEY (user_id)
        REFERENCES users (user_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------
-- Audit trail of administrative and security-relevant actions.
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_logs (
    audit_id            BIGINT UNSIGNED  NOT NULL AUTO_INCREMENT,
    user_id             INT UNSIGNED     NULL,
    username            VARCHAR(100)     NULL,
    action              VARCHAR(60)      NOT NULL,
    entity_type         VARCHAR(40)      NULL,
    entity_id           VARCHAR(64)      NULL,
    details             TEXT             NULL,
    ip_address          VARCHAR(45)      NULL,
    created_at          DATETIME(3)      NOT NULL,
    PRIMARY KEY (audit_id),
    KEY idx_audit_time (created_at),
    KEY idx_audit_action (action),
    KEY idx_audit_user (user_id),
    CONSTRAINT fk_audit_user FOREIGN KEY (user_id)
        REFERENCES users (user_id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
