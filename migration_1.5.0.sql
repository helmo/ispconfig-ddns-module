-- Expand DDNS token storage for bcrypt, Drupal 7, crypt, and other password hashes.
ALTER TABLE `ddns_token`
    MODIFY COLUMN `token` varchar(255) NOT NULL DEFAULT '';

-- Track when DDNS tokens are created and last successfully used.
ALTER TABLE `ddns_token`
    ADD COLUMN `created_at` datetime DEFAULT NULL,
    ADD COLUMN `last_used_at` datetime DEFAULT NULL;

-- Existing rows remain NULL; new rows receive their creation timestamp automatically.
ALTER TABLE `ddns_token`
    MODIFY COLUMN `created_at` datetime NULL DEFAULT CURRENT_TIMESTAMP;
