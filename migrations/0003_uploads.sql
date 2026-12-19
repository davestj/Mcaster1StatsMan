-- Mounts the server marks as private must not appear on public pages.
ALTER TABLE mounts ADD COLUMN is_public BOOLEAN NOT NULL DEFAULT FALSE AFTER is_live;

-- Pages made from templates, and database backups, sent on a schedule.
-- Logins are not stored: the system's ssh uses your own keys and ~/.ssh/config.
CREATE TABLE uploads (
  id          INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  name        VARCHAR(100) NOT NULL,
  kind        ENUM('page','backup') NOT NULL,
  template    VARCHAR(100) NULL COMMENT 'pages only',
  server_id   INT UNSIGNED NULL COMMENT 'pages only: limit to one server',
  method      ENUM('sftp','scp') NOT NULL DEFAULT 'sftp',
  host        VARCHAR(255) NULL COMMENT 'ssh host or alias; NULL = this computer',
  path        VARCHAR(500) NOT NULL COMMENT 'file for pages, folder for backups',
  interval_s  INT UNSIGNED NOT NULL,
  enabled     BOOLEAN      NOT NULL DEFAULT TRUE,
  last_run_at DATETIME     NULL,
  last_ok_at  DATETIME     NULL,
  last_error  VARCHAR(500) NULL,
  UNIQUE KEY uq_uploads_name (name),
  CONSTRAINT fk_up_server FOREIGN KEY (server_id) REFERENCES servers (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
