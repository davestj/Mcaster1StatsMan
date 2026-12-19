-- People who can use the web interface.
ALTER TABLE web_users
  ADD COLUMN email           VARCHAR(255) NULL AFTER username,
  ADD COLUMN role            ENUM('admin','staff') NOT NULL DEFAULT 'admin' AFTER email,
  ADD COLUMN active          BOOLEAN NOT NULL DEFAULT TRUE AFTER role,
  ADD COLUMN must_change     BOOLEAN NOT NULL DEFAULT FALSE COMMENT 'temporary password' AFTER password_hash,
  ADD COLUMN password_login  BOOLEAN NOT NULL DEFAULT TRUE COMMENT 'FALSE = passkeys only' AFTER must_change,
  ADD COLUMN totp_secret_enc VARBINARY(255) NULL COMMENT 'authenticator app',
  ADD COLUMN totp_last_step  BIGINT NULL COMMENT 'a code works only once',
  ADD COLUMN last_login_at   DATETIME NULL,
  ADD UNIQUE KEY uq_web_users_email (email);

CREATE TABLE web_passkeys (
  id            INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  user_id       INT UNSIGNED NOT NULL,
  name          VARCHAR(100) NOT NULL,
  site          VARCHAR(255) NOT NULL COMMENT 'host name it was made for; it works only there',
  credential    LONGTEXT     NOT NULL COMMENT 'public key and counter, JSON',
  created_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_used_at  DATETIME     NULL,
  KEY ix_passkeys_user (user_id, site),
  CONSTRAINT fk_passkeys_user FOREIGN KEY (user_id) REFERENCES web_users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
