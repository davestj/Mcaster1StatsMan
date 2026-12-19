-- All times are UTC.

CREATE TABLE settings (
  name        VARCHAR(64)  NOT NULL PRIMARY KEY,
  value       VARCHAR(255) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 'running' or 'stopped': the Start/Stop button, shared by CLI, daemon and GUI.
INSERT INTO settings (name, value) VALUES ('collector_state', 'running');

-- Replaces the server list in Castit.ini and scastd_memberinfo.
CREATE TABLE servers (
  id                 INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  name               VARCHAR(100) NOT NULL,
  server_type        ENUM('dnas','icecast2','shoutcast2','steamcast') NOT NULL DEFAULT 'dnas',
  base_url           VARCHAR(255) NOT NULL,
  enabled            BOOLEAN      NOT NULL DEFAULT TRUE,
  poll_interval_s    INT UNSIGNED NOT NULL DEFAULT 30,
  admin_user         VARCHAR(100) NULL,
  admin_password_enc VARBINARY(512) NULL COMMENT 'nonce + ChaCha20-Poly1305, bound to base_url',
  server_start       DATETIME     NULL,
  build              VARCHAR(100) NULL,
  last_poll_at       DATETIME(3)  NULL,
  last_ok_at         DATETIME(3)  NULL,
  last_error         VARCHAR(500) NULL,
  created_at         DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_servers_name (name),
  UNIQUE KEY uq_servers_url (base_url)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE mounts (
  id            INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  server_id     INT UNSIGNED NOT NULL,
  mount         VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  is_live       BOOLEAN      NOT NULL DEFAULT FALSE,
  mount_type    VARCHAR(50)  NOT NULL DEFAULT '',
  stream_name   VARCHAR(255) NOT NULL DEFAULT '',
  description   VARCHAR(500) NOT NULL DEFAULT '',
  genre         VARCHAR(255) NOT NULL DEFAULT '',
  content_type  VARCHAR(100) NOT NULL DEFAULT '',
  listen_url    VARCHAR(500) NOT NULL DEFAULT '',
  bitrate_kbps  BIGINT       NULL,
  samplerate    BIGINT       NULL,
  channels      BIGINT       NULL,
  max_listeners BIGINT       NULL COMMENT 'NULL = unlimited or not reported',
  icy2          LONGTEXT     NOT NULL COMMENT 'JSON object of icy2-* fields',
  first_seen    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_mounts (server_id, mount),
  CONSTRAINT fk_mounts_server FOREIGN KEY (server_id) REFERENCES servers (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- *_total are the server's own counters, which reset when it restarts.
-- *_delta is the change since the previous sample; NULL when that is unknown.
CREATE TABLE server_samples (
  server_id             INT UNSIGNED NOT NULL,
  ts                    DATETIME(3)  NOT NULL,
  up                    BOOLEAN      NOT NULL,
  response_ms           INT UNSIGNED NULL,
  listeners             BIGINT NULL,
  sources               BIGINT NULL,
  clients               BIGINT NULL,
  outgoing_kbps         BIGINT NULL,
  connections_total     BIGINT NULL,
  connections_delta     BIGINT NULL,
  listener_conns_total  BIGINT NULL,
  listener_conns_delta  BIGINT NULL,
  kbytes_read_total     BIGINT NULL,
  kbytes_read_delta     BIGINT NULL,
  kbytes_sent_total     BIGINT NULL,
  kbytes_sent_delta     BIGINT NULL,
  PRIMARY KEY (server_id, ts),
  CONSTRAINT fk_ss_server FOREIGN KEY (server_id) REFERENCES servers (id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE mount_samples (
  mount_id              INT UNSIGNED NOT NULL,
  ts                    DATETIME(3)  NOT NULL,
  listeners             BIGINT NULL,
  listener_peak         BIGINT NULL,
  slow_listeners        BIGINT NULL,
  incoming_bps          BIGINT NULL,
  outgoing_kbps         BIGINT NULL,
  listener_conns_total  BIGINT NULL,
  listener_conns_delta  BIGINT NULL,
  bytes_read_total      BIGINT NULL,
  bytes_read_delta      BIGINT NULL,
  bytes_sent_total      BIGINT NULL,
  bytes_sent_delta      BIGINT NULL,
  PRIMARY KEY (mount_id, ts),
  KEY ix_ms_ts (ts),
  CONSTRAINT fk_ms_mount FOREIGN KEY (mount_id) REFERENCES mounts (id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE song_history (
  id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  mount_id    INT UNSIGNED NOT NULL,
  title       VARCHAR(500) NOT NULL,
  started_at  DATETIME     NOT NULL,
  ended_at    DATETIME     NULL COMMENT 'NULL = playing now',
  listeners   BIGINT       NULL COMMENT 'listeners when first seen',
  KEY ix_song_mount (mount_id, started_at),
  CONSTRAINT fk_song_mount FOREIGN KEY (mount_id) REFERENCES mounts (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Abuse control data. Holds personal data (IP addresses): keep out of any public output.
-- IPv4 is stored as ::ffff:a.b.c.d so one indexed column handles both families.
CREATE TABLE listener_sessions (
  id               BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  mount_id         INT UNSIGNED NOT NULL,
  client_id        BIGINT UNSIGNED NOT NULL COMMENT 'id assigned by the server; usable for kick',
  ip               INET6        NOT NULL,
  user_agent       VARCHAR(500) NOT NULL DEFAULT '',
  referer          VARCHAR(500) NOT NULL DEFAULT '',
  username         VARCHAR(255) NOT NULL DEFAULT '',
  connected_at     DATETIME     NOT NULL,
  last_seen        DATETIME     NOT NULL,
  disconnected_at  DATETIME     NULL COMMENT 'NULL = still connected; accurate to one poll interval',
  KEY ix_ls_open (mount_id, disconnected_at),
  KEY ix_ls_ip (ip, connected_at),
  CONSTRAINT fk_ls_mount FOREIGN KEY (mount_id) REFERENCES mounts (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE events (
  id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  server_id  INT UNSIGNED NULL,
  ts         DATETIME(3)  NOT NULL,
  kind       VARCHAR(40)  NOT NULL,
  message    VARCHAR(500) NOT NULL,
  KEY ix_events_ts (ts),
  CONSTRAINT fk_ev_server FOREIGN KEY (server_id) REFERENCES servers (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
