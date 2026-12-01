-- Allow SFTP backup destinations to authenticate with a password instead of
-- an SSH key (e.g. Hetzner Storage Box accounts). Stored sealed like other
-- destination secrets.
ALTER TABLE backup_destinations ADD COLUMN sftp_password TEXT NOT NULL DEFAULT '';
