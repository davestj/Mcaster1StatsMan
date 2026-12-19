-- The complete latest answer from each server, so no field is ever lost.
CREATE TABLE server_latest (
  server_id  INT UNSIGNED NOT NULL PRIMARY KEY,
  ts         DATETIME(3)  NOT NULL,
  data       LONGTEXT     NOT NULL COMMENT 'JSON, all fields except the mounts',
  CONSTRAINT fk_sl_server FOREIGN KEY (server_id) REFERENCES servers (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE mount_latest (
  mount_id  INT UNSIGNED NOT NULL PRIMARY KEY,
  ts        DATETIME(3)  NOT NULL,
  data      LONGTEXT     NOT NULL COMMENT 'JSON, all fields',
  CONSTRAINT fk_ml_mount FOREIGN KEY (mount_id) REFERENCES mounts (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

ALTER TABLE listener_sessions
  ADD COLUMN lag BIGINT NULL COMMENT 'bytes behind the live stream, when last seen' AFTER username;
