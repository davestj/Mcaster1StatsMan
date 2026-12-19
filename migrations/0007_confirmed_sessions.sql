-- When the person last proved who they are in this session. Sensitive changes
-- need that to be recent, so an unlocked browser or stolen cookie is not enough.
ALTER TABLE web_sessions
  ADD COLUMN confirmed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP;
