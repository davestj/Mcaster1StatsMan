-- Where the server reads banned addresses, like an upload target (host:/path or /path).
-- DNAS and Icecast2 only; SHOUTcast v2 is told directly.
ALTER TABLE servers
  ADD COLUMN ban_file    VARCHAR(500) NULL AFTER admin_password_enc,
  ADD COLUMN rules_error VARCHAR(500) NULL AFTER last_error;

CREATE TABLE ip_rules (
  id          INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  kind        ENUM('ban','reserve') NOT NULL,
  address     VARCHAR(50)  NOT NULL COMMENT 'one address, or a.b.c.0/24',
  server_id   INT UNSIGNED NULL COMMENT 'NULL = every server',
  note        VARCHAR(255) NOT NULL DEFAULT '',
  created_at  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY ix_rules_address (address),
  CONSTRAINT fk_rules_server FOREIGN KEY (server_id) REFERENCES servers (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- What each server has been told, so changes can be worked out.
CREATE TABLE ip_rules_applied (
  server_id  INT UNSIGNED NOT NULL,
  kind       ENUM('ban','reserve') NOT NULL,
  address    VARCHAR(50)  NOT NULL,
  PRIMARY KEY (server_id, kind, address),
  CONSTRAINT fk_applied_server FOREIGN KEY (server_id) REFERENCES servers (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
