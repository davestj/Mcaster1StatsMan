-- Listener sessions hold IP addresses: kept for a year unless changed in Settings.
INSERT INTO settings (name, value) VALUES ('listener_days', '365')
  ON DUPLICATE KEY UPDATE name = name;
