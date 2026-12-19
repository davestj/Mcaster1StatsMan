-- How long to keep detail, in days. Hourly and daily summaries are kept forever.
INSERT INTO settings (name, value) VALUES ('raw_days', '14'), ('five_minute_days', '90');

-- Summaries per 5 minutes (300), hour (3600) and UTC day (86400).
-- Average listeners = listeners_sum / samples.
CREATE TABLE mount_rollups (
  mount_id        INT UNSIGNED NOT NULL,
  bucket_s        INT UNSIGNED NOT NULL,
  start           DATETIME     NOT NULL,
  samples         BIGINT       NOT NULL COMMENT 'samples with a listener count',
  listeners_sum   BIGINT       NOT NULL,
  listeners_max   BIGINT       NULL,
  listener_conns  BIGINT       NULL,
  bytes_read      BIGINT       NULL,
  bytes_sent      BIGINT       NULL,
  PRIMARY KEY (mount_id, bucket_s, start),
  KEY ix_mr_prune (bucket_s, start),
  CONSTRAINT fk_mr_mount FOREIGN KEY (mount_id) REFERENCES mounts (id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE server_rollups (
  server_id       INT UNSIGNED NOT NULL,
  bucket_s        INT UNSIGNED NOT NULL,
  start           DATETIME     NOT NULL,
  polls           BIGINT       NOT NULL,
  polls_up        BIGINT       NOT NULL COMMENT 'uptime = polls_up / polls',
  samples         BIGINT       NOT NULL COMMENT 'samples with a listener count',
  listeners_sum   BIGINT       NOT NULL,
  listeners_max   BIGINT       NULL,
  listener_conns  BIGINT       NULL,
  bytes_read      BIGINT       NULL,
  bytes_sent      BIGINT       NULL,
  PRIMARY KEY (server_id, bucket_s, start),
  CONSTRAINT fk_sr_server FOREIGN KEY (server_id) REFERENCES servers (id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE web_users (
  id             INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  username       VARCHAR(100) NOT NULL,
  password_hash  VARCHAR(255) NOT NULL COMMENT 'Argon2id',
  created_at     DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_web_users (username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE web_sessions (
  token_hash  BINARY(32)   NOT NULL PRIMARY KEY COMMENT 'SHA-256 of the cookie value',
  user_id     INT UNSIGNED NOT NULL,
  expires_at  DATETIME     NOT NULL,
  CONSTRAINT fk_ws_user FOREIGN KEY (user_id) REFERENCES web_users (id) ON DELETE CASCADE
) ENGINE=InnoDB;

ALTER TABLE listener_sessions ADD KEY ix_ls_connected (connected_at);
