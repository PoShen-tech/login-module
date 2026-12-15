CREATE TABLE users (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  email VARCHAR(255) NOT NULL,
  email_verified_at BIGINT NULL,
  password_hash VARCHAR(255) NULL,
  name VARCHAR(255) NULL,
  phone VARCHAR(20) NULL,
  phone_verified TINYINT(1) NOT NULL DEFAULT 0,
  totp_secret_enc VARCHAR(255) NULL,
  totp_enabled TINYINT(1) NOT NULL DEFAULT 0,
  totp_last_step BIGINT NOT NULL DEFAULT 0,
  email_otp_enabled TINYINT(1) NOT NULL DEFAULT 0,
  sms_otp_enabled TINYINT(1) NOT NULL DEFAULT 0,
  backup_codes TEXT NULL,
  created_at BIGINT NOT NULL,
  last_login_at BIGINT NULL,
  UNIQUE KEY uq_users_email (email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE user_identities (
  provider VARCHAR(32) NOT NULL,
  subject VARCHAR(255) NOT NULL,
  user_id BIGINT UNSIGNED NOT NULL,
  email VARCHAR(255) NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (provider, subject),
  KEY idx_identities_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE login_tokens (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  user_id BIGINT UNSIGNED NOT NULL,
  purpose VARCHAR(32) NOT NULL,
  token_hash CHAR(64) NOT NULL,
  expires_at BIGINT NOT NULL,
  used_at BIGINT NULL,
  UNIQUE KEY uq_tokens_hash (purpose, token_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE trusted_devices (
  user_id BIGINT UNSIGNED NOT NULL,
  token_hash CHAR(64) NOT NULL,
  expires_at BIGINT NOT NULL,
  PRIMARY KEY (user_id, token_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE rate_limits (
  k VARCHAR(128) NOT NULL PRIMARY KEY,
  hits INT NOT NULL,
  reset_at BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
