CREATE TABLE users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL COLLATE NOCASE UNIQUE,
  email_verified_at INTEGER NULL,
  password_hash TEXT NULL,
  name TEXT NULL,
  phone TEXT NULL,
  phone_verified INTEGER NOT NULL DEFAULT 0,
  totp_secret_enc TEXT NULL,
  totp_enabled INTEGER NOT NULL DEFAULT 0,
  totp_last_step INTEGER NOT NULL DEFAULT 0,
  email_otp_enabled INTEGER NOT NULL DEFAULT 0,
  sms_otp_enabled INTEGER NOT NULL DEFAULT 0,
  backup_codes TEXT NULL,
  created_at INTEGER NOT NULL,
  last_login_at INTEGER NULL
);
CREATE TABLE user_identities (
  provider TEXT NOT NULL,
  subject TEXT NOT NULL,
  user_id INTEGER NOT NULL,
  email TEXT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (provider, subject)
);
CREATE TABLE login_tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  purpose TEXT NOT NULL,
  token_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER NULL,
  UNIQUE (purpose, token_hash)
);
CREATE TABLE trusted_devices (
  user_id INTEGER NOT NULL,
  token_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, token_hash)
);
CREATE TABLE rate_limits (
  k TEXT NOT NULL PRIMARY KEY,
  hits INTEGER NOT NULL,
  reset_at INTEGER NOT NULL
);
