-- Schema for easyepdg-dns (MariaDB 10.5+)
--
-- MariaDB only stores registered ePDG AAAA records. DNS query rate limits are configured in
-- config.toml / command-line flags and are never stored in the database.

CREATE TABLE IF NOT EXISTS epdg_aaaa_records (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    mcc_bcd SMALLINT UNSIGNED NOT NULL,
    mnc_bcd SMALLINT UNSIGNED NOT NULL,
    key_v4 INT UNSIGNED NOT NULL,
    epdg_ipv6 VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    epdg_ipv6_bin BINARY(16) NOT NULL,
    ttl INT UNSIGNED NOT NULL,
    valid_duration_secs INT UNSIGNED NOT NULL,
    expires_at DATETIME(3) NOT NULL,
    created_at DATETIME(3) NOT NULL,
    updated_at DATETIME(3) NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uk_epdg_slot (mcc_bcd, mnc_bcd, key_v4),
    KEY idx_epdg_aaaa_expires_at (expires_at),
    CONSTRAINT chk_epdg_mcc_bcd CHECK (mcc_bcd >= 1 AND mcc_bcd <= 2457),
    CONSTRAINT chk_epdg_mnc_bcd CHECK (mnc_bcd <= 2457),
    CONSTRAINT chk_epdg_key_nonzero CHECK (key_v4 >= 1),
    CONSTRAINT chk_epdg_valid_secs CHECK (valid_duration_secs >= 1 AND valid_duration_secs <= 604800)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Writer's /48 (IPv6) or /24 (IPv4), used to cap active records per client network
-- (aaaa.max_active_records_per_subnet). Idempotent so existing tables are upgraded in place.
ALTER TABLE epdg_aaaa_records
    ADD COLUMN IF NOT EXISTS creator_subnet VARCHAR(49) CHARACTER SET ascii COLLATE ascii_bin NULL DEFAULT NULL;

CREATE INDEX IF NOT EXISTS idx_epdg_creator_subnet ON epdg_aaaa_records (creator_subnet, expires_at);

-- Records used to take an optional update token. A record now belongs only to the IPv4 address it
-- was registered from, so the old column is removed from existing tables.
ALTER TABLE epdg_aaaa_records DROP COLUMN IF EXISTS token_sha256;
