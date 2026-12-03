use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use chrono::{DateTime, Utc};
use mysql::prelude::*;
use mysql::{Opts, OptsBuilder, Pool, PoolConstraints, PoolOpts, TxOpts, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::config::DatabaseConfig;
use crate::encoding::EpdgSlotKey;

const MIGRATION_SQL: &str = include_str!("../migrations/001_init.sql");
const DNS_DB_TIMEOUT: Duration = Duration::from_millis(350);
const HTTP_DB_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Error)]
pub enum DbOpError {
    #[error("database busy or timed out")]
    Overloaded,
    #[error("record is protected by an update token")]
    TokenMismatch,
    #[error("cannot attach a new ownership token to an already-active tokenless record")]
    TokenLockoutDisallowed,
    #[error("active AAAA record quota ({0}) reached")]
    QuotaExceeded(u64),
    #[error("this client network already has {0} active AAAA records")]
    SubnetQuotaExceeded(u64),
    #[error("{0}")]
    Internal(#[from] anyhow::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpdgAaaaRecord {
    pub id: u64,
    pub slot: EpdgSlotKey,
    pub epdg_ipv6: Ipv6Addr,
    pub ttl: u32,
    pub valid_duration_secs: u32,
    pub remaining_secs: u32,
    pub remaining_ms: u64,
    pub token_protected: bool,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct UpsertEpdgAaaaInput {
    pub slot: EpdgSlotKey,
    pub epdg_ipv6: Ipv6Addr,
    pub ttl: u32,
    pub valid_duration_secs: u32,
    pub provided_token: Option<String>,
    pub max_active_records: u64,
    /// The writer's /48 (IPv6) or /24 (IPv4), e.g. `2001:db8:1::/48`.
    pub creator_subnet: String,
    pub max_active_records_per_subnet: u64,
}

type RawEpdgAaaaTuple = (
    u64,
    u16,
    u16,
    u32,
    Vec<u8>,
    u32,
    u32,
    Option<Vec<u8>>,
    i64,
    i64,
    i64,
    i64,
);

#[derive(Clone)]
pub struct Database {
    pool: Pool,
    dns_sem: Arc<Semaphore>,
    http_sem: Arc<Semaphore>,
}

impl Database {
    pub async fn connect(cfg: &DatabaseConfig) -> Result<Self> {
        let cfg_clone = cfg.clone();
        let pool = tokio::task::spawn_blocking(move || -> Result<Pool> {
            let base_opts = Opts::from_url(&cfg_clone.url)
                .context("invalid MariaDB connection URL in database.url")?;
            let constraints = PoolConstraints::new(cfg_clone.pool_min, cfg_clone.pool_max)
                .ok_or_else(|| anyhow!("invalid database pool constraints"))?;
            let pool_opts = PoolOpts::default()
                .with_constraints(constraints)
                .with_reset_connection(false);
            let builder = OptsBuilder::from_opts(base_opts)
                .pool_opts(pool_opts)
                .tcp_connect_timeout(Some(Duration::from_secs(3)))
                .read_timeout(Some(Duration::from_secs(5)))
                .write_timeout(Some(Duration::from_secs(5)))
                .init(vec!["SET time_zone = '+00:00'".to_string()]);
            let pool = Pool::new(builder).context("failed to create MariaDB pool")?;

            let mut conn = pool
                .get_conn()
                .context("failed initial connection to MariaDB")?;
            if cfg_clone.auto_migrate {
                for raw_stmt in MIGRATION_SQL.split(';') {
                    let stmt: String = raw_stmt
                        .lines()
                        .filter(|l| !l.trim_start().starts_with("--"))
                        .collect::<Vec<_>>()
                        .join("\n");
                    if !stmt.trim().is_empty() {
                        conn.query_drop(stmt.trim())
                            .context("failed running MariaDB schema migration")?;
                    }
                }
            }
            Ok(pool)
        })
        .await
        .context("database init task panicked")??;

        let (dns_permits, http_permits) = split_pool_permits(cfg.pool_max);

        Ok(Self {
            pool,
            dns_sem: Arc::new(Semaphore::new(dns_permits)),
            http_sem: Arc::new(Semaphore::new(http_permits)),
        })
    }

    pub async fn ping(&self) -> std::result::Result<(), DbOpError> {
        let permit = timeout(HTTP_DB_TIMEOUT, self.http_sem.clone().acquire_owned())
            .await
            .map_err(|_| DbOpError::Overloaded)?
            .map_err(|_| DbOpError::Overloaded)?;
        let pool = self.pool.clone();
        timeout(
            HTTP_DB_TIMEOUT,
            tokio::task::spawn_blocking(move || -> Result<()> {
                let _permit = permit;
                let mut conn = pool.get_conn().context("failed to acquire DB connection")?;
                let one: Option<u8> = conn.query_first("SELECT 1")?;
                ensure!(one == Some(1), "unexpected ping result from MariaDB");
                Ok(())
            }),
        )
        .await
        .map_err(|_| DbOpError::Overloaded)?
        .context("database ping task panicked")?
        .map_err(DbOpError::Internal)
    }

    pub async fn upsert_epdg_aaaa(
        &self,
        input: UpsertEpdgAaaaInput,
    ) -> std::result::Result<EpdgAaaaRecord, DbOpError> {
        let permit = timeout(HTTP_DB_TIMEOUT, self.http_sem.clone().acquire_owned())
            .await
            .map_err(|_| DbOpError::Overloaded)?
            .map_err(|_| DbOpError::Overloaded)?;
        let pool = self.pool.clone();

        timeout(
            HTTP_DB_TIMEOUT,
            tokio::task::spawn_blocking(
                move || -> std::result::Result<EpdgAaaaRecord, DbOpError> {
                    let _permit = permit;
                    let mut conn = pool.get_conn().context("failed to acquire DB connection")?;
                    let mut tx = conn
                        .start_transaction(TxOpts::default())
                        .context("failed starting MariaDB transaction")?;

                    let provided_hash = input.provided_token.as_deref().map(hash_token);

                    let existing: Option<(Option<Vec<u8>>, u8)> = tx
                        .exec_first(
                            r#"
                            SELECT token_sha256, (expires_at > UTC_TIMESTAMP(3)) AS is_active
                            FROM epdg_aaaa_records
                            WHERE mcc_bcd = :mcc_bcd
                              AND mnc_bcd = :mnc_bcd
                              AND key_v4 = :key_v4
                            FOR UPDATE
                            "#,
                            params! {
                                "mcc_bcd" => input.slot.mcc_bcd,
                                "mnc_bcd" => input.slot.mnc_bcd,
                                "key_v4" => input.slot.key_v4,
                            },
                        )
                        .context("failed checking existing epdg_aaaa_records row")?;

                    match existing {
                        Some((Some(stored_hash), 1..=u8::MAX)) => {
                            let ok = provided_hash.as_ref().is_some_and(|h| {
                                constant_time_eq(h.as_slice(), stored_hash.as_slice())
                            });
                            if !ok {
                                return Err(DbOpError::TokenMismatch);
                            }
                        }
                        None | Some((_, 0)) => {
                            let active_count: u64 = tx
                                .query_first(
                                    "SELECT COUNT(*) FROM epdg_aaaa_records WHERE expires_at > UTC_TIMESTAMP(3)",
                                )
                                .context("failed counting active epdg_aaaa_records")?
                                .unwrap_or(0);
                            if active_count >= input.max_active_records {
                                return Err(DbOpError::QuotaExceeded(input.max_active_records));
                            }
                            let subnet_count: u64 = tx
                                .exec_first(
                                    r#"
                                    SELECT COUNT(*) FROM epdg_aaaa_records
                                    WHERE creator_subnet = :subnet AND expires_at > UTC_TIMESTAMP(3)
                                    "#,
                                    params! { "subnet" => &input.creator_subnet },
                                )
                                .context("failed counting active records for client subnet")?
                                .unwrap_or(0);
                            if subnet_count >= input.max_active_records_per_subnet {
                                return Err(DbOpError::SubnetQuotaExceeded(
                                    input.max_active_records_per_subnet,
                                ));
                            }
                        }
                        Some((None, 1..=u8::MAX)) => {
                            if provided_hash.is_some() {
                                return Err(DbOpError::TokenLockoutDisallowed);
                            }
                        }
                    }

                    let ipv6_str = input.epdg_ipv6.to_string();
                    let ipv6_bin = input.epdg_ipv6.octets().to_vec();
                    let token_bytes = provided_hash.map(|h| h.to_vec());

                    tx.exec_drop(
                        r#"
                        INSERT INTO epdg_aaaa_records
                            (mcc_bcd, mnc_bcd, key_v4, epdg_ipv6, epdg_ipv6_bin, ttl,
                             valid_duration_secs, token_sha256, creator_subnet,
                             expires_at, created_at, updated_at)
                        VALUES
                            (:mcc_bcd, :mnc_bcd, :key_v4, :epdg_ipv6, :epdg_ipv6_bin, :ttl,
                             :valid_secs, :token_sha256, :creator_subnet,
                             DATE_ADD(UTC_TIMESTAMP(3), INTERVAL :valid_secs SECOND),
                             UTC_TIMESTAMP(3), UTC_TIMESTAMP(3))
                        ON DUPLICATE KEY UPDATE
                            epdg_ipv6 = VALUES(epdg_ipv6),
                            epdg_ipv6_bin = VALUES(epdg_ipv6_bin),
                            ttl = VALUES(ttl),
                            valid_duration_secs = VALUES(valid_duration_secs),
                            token_sha256 = VALUES(token_sha256),
                            creator_subnet = VALUES(creator_subnet),
                            expires_at = DATE_ADD(UTC_TIMESTAMP(3), INTERVAL VALUES(valid_duration_secs) SECOND),
                            updated_at = UTC_TIMESTAMP(3)
                        "#,
                        params! {
                            "mcc_bcd" => input.slot.mcc_bcd,
                            "mnc_bcd" => input.slot.mnc_bcd,
                            "key_v4" => input.slot.key_v4,
                            "epdg_ipv6" => &ipv6_str,
                            "epdg_ipv6_bin" => &ipv6_bin,
                            "ttl" => input.ttl,
                            "valid_secs" => input.valid_duration_secs,
                            "token_sha256" => token_bytes,
                            "creator_subnet" => &input.creator_subnet,
                        },
                    )
                    .context("failed to upsert epdg_aaaa_records row")?;

                    let rec = fetch_active_slot_exec(&mut tx, input.slot)?
                        .ok_or_else(|| anyhow!("upserted epdg_aaaa_records row missing"))?;
                    tx.commit().context("failed committing epdg AAAA upsert")?;
                    Ok(rec)
                },
            ),
        )
        .await
        .map_err(|_| DbOpError::Overloaded)?
        .context("upsert_epdg_aaaa task panicked")?
    }

    pub async fn get_active_epdg_aaaa_for_dns(
        &self,
        slot: EpdgSlotKey,
    ) -> std::result::Result<Option<EpdgAaaaRecord>, DbOpError> {
        let Ok(permit) = self.dns_sem.clone().try_acquire_owned() else {
            return Err(DbOpError::Overloaded);
        };
        let pool = self.pool.clone();

        timeout(
            DNS_DB_TIMEOUT,
            tokio::task::spawn_blocking(move || -> Result<Option<EpdgAaaaRecord>> {
                let _permit = permit;
                let mut conn = pool.get_conn().context("failed to acquire DB connection")?;
                fetch_active_slot_exec(&mut conn, slot)
            }),
        )
        .await
        .map_err(|_| DbOpError::Overloaded)?
        .context("get_active_epdg_aaaa_for_dns task panicked")?
        .map_err(DbOpError::Internal)
    }

    pub async fn get_active_epdg_aaaa_by_slot(
        &self,
        slot: EpdgSlotKey,
    ) -> std::result::Result<Option<EpdgAaaaRecord>, DbOpError> {
        let permit = timeout(HTTP_DB_TIMEOUT, self.http_sem.clone().acquire_owned())
            .await
            .map_err(|_| DbOpError::Overloaded)?
            .map_err(|_| DbOpError::Overloaded)?;
        let pool = self.pool.clone();

        timeout(
            HTTP_DB_TIMEOUT,
            tokio::task::spawn_blocking(move || -> Result<Option<EpdgAaaaRecord>> {
                let _permit = permit;
                let mut conn = pool.get_conn().context("failed to acquire DB connection")?;
                fetch_active_slot_exec(&mut conn, slot)
            }),
        )
        .await
        .map_err(|_| DbOpError::Overloaded)?
        .context("get_active_epdg_aaaa_by_slot task panicked")?
        .map_err(DbOpError::Internal)
    }

    pub async fn delete_epdg_aaaa_by_slot(
        &self,
        slot: EpdgSlotKey,
        provided_token: Option<String>,
    ) -> std::result::Result<bool, DbOpError> {
        let permit = timeout(HTTP_DB_TIMEOUT, self.http_sem.clone().acquire_owned())
            .await
            .map_err(|_| DbOpError::Overloaded)?
            .map_err(|_| DbOpError::Overloaded)?;
        let pool = self.pool.clone();

        timeout(
            HTTP_DB_TIMEOUT,
            tokio::task::spawn_blocking(move || -> std::result::Result<bool, DbOpError> {
                let _permit = permit;
                let mut conn = pool.get_conn().context("failed to acquire DB connection")?;
                let mut tx = conn
                    .start_transaction(TxOpts::default())
                    .context("failed starting transaction")?;

                let existing: Option<(Option<Vec<u8>>, u8)> = tx
                    .exec_first(
                        r#"
                        SELECT token_sha256, (expires_at > UTC_TIMESTAMP(3)) AS is_active
                        FROM epdg_aaaa_records
                        WHERE mcc_bcd = :mcc_bcd
                          AND mnc_bcd = :mnc_bcd
                          AND key_v4 = :key_v4
                        FOR UPDATE
                        "#,
                        params! {
                            "mcc_bcd" => slot.mcc_bcd,
                            "mnc_bcd" => slot.mnc_bcd,
                            "key_v4" => slot.key_v4,
                        },
                    )
                    .context("failed querying epdg_aaaa_records for delete")?;

                let Some((token_opt, is_active)) = existing else {
                    return Ok(false);
                };
                if is_active != 0
                    && let Some(stored_hash) = token_opt
                {
                    let provided_hash = provided_token.as_deref().map(hash_token);
                    let ok = provided_hash
                        .as_ref()
                        .is_some_and(|h| constant_time_eq(h.as_slice(), stored_hash.as_slice()));
                    if !ok {
                        return Err(DbOpError::TokenMismatch);
                    }
                }

                tx.exec_drop(
                    r#"
                    DELETE FROM epdg_aaaa_records
                    WHERE mcc_bcd = :mcc_bcd
                      AND mnc_bcd = :mnc_bcd
                      AND key_v4 = :key_v4
                    "#,
                    params! {
                        "mcc_bcd" => slot.mcc_bcd,
                        "mnc_bcd" => slot.mnc_bcd,
                        "key_v4" => slot.key_v4,
                    },
                )
                .context("failed deleting epdg_aaaa_records row")?;
                let deleted = tx.affected_rows() > 0;
                tx.commit().context("failed committing delete")?;
                Ok(deleted)
            }),
        )
        .await
        .map_err(|_| DbOpError::Overloaded)?
        .context("delete_epdg_aaaa_by_slot task panicked")?
    }

    pub async fn purge_expired_aaaa(&self, batch_limit: u32) -> Result<u64> {
        let _permit = self
            .http_sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| anyhow!("DB semaphore closed"))?;
        let pool = self.pool.clone();
        tokio::task::spawn_blocking(move || -> Result<u64> {
            let mut conn = pool.get_conn().context("failed to acquire DB connection")?;
            let mut total = 0u64;
            for _ in 0..20 {
                conn.exec_drop(
                    "DELETE FROM epdg_aaaa_records WHERE expires_at <= UTC_TIMESTAMP(3) LIMIT :lim",
                    params! { "lim" => batch_limit },
                )?;
                let n = conn.affected_rows();
                total += n;
                if n < batch_limit as u64 {
                    break;
                }
            }
            Ok(total)
        })
        .await
        .context("purge_expired_aaaa task panicked")?
    }
}

/// Splits `pool_max` connections into `(dns, http)` permits: DNS lookups keep three quarters
/// reserved, so slow or numerous HTTP requests (and the cleanup task) can never take every
/// connection. Together they never exceed the pool size, so a permit holder never waits for a
/// connection.
pub fn split_pool_permits(pool_max: usize) -> (usize, usize) {
    let http = (pool_max / 4).max(1);
    (pool_max.saturating_sub(http).max(1), http)
}

fn fetch_active_slot_exec<T: Queryable>(
    conn: &mut T,
    slot: EpdgSlotKey,
) -> Result<Option<EpdgAaaaRecord>> {
    let row: Option<RawEpdgAaaaTuple> = conn.exec_first(
        r#"
        SELECT id, mcc_bcd, mnc_bcd, key_v4, epdg_ipv6_bin, ttl, valid_duration_secs, token_sha256,
               GREATEST(0, CAST(TIMESTAMPDIFF(MICROSECOND, UTC_TIMESTAMP(3), expires_at) / 1000 AS SIGNED)) AS remaining_ms,
               CAST(UNIX_TIMESTAMP(expires_at) * 1000 AS SIGNED),
               CAST(UNIX_TIMESTAMP(created_at) * 1000 AS SIGNED),
               CAST(UNIX_TIMESTAMP(updated_at) * 1000 AS SIGNED)
        FROM epdg_aaaa_records
        WHERE mcc_bcd = :mcc_bcd
          AND mnc_bcd = :mnc_bcd
          AND key_v4 = :key_v4
          AND expires_at > UTC_TIMESTAMP(3)
        "#,
        params! {
            "mcc_bcd" => slot.mcc_bcd,
            "mnc_bcd" => slot.mnc_bcd,
            "key_v4" => slot.key_v4,
        },
    )?;

    let Some((
        id,
        mcc_bcd,
        mnc_bcd,
        key_v4,
        ipv6_bin,
        ttl,
        valid_duration_secs,
        token_sha256,
        remaining_ms_i64,
        expires_ms,
        created_ms,
        updated_ms,
    )) = row
    else {
        return Ok(None);
    };

    let octets: [u8; 16] = ipv6_bin.try_into().map_err(|_| {
        anyhow!("corrupt epdg_ipv6_bin length in epdg_aaaa_records (expected 16 bytes)")
    })?;
    let epdg_ipv6 = Ipv6Addr::from(octets);
    let remaining_ms = remaining_ms_i64.max(0) as u64;
    let remaining_secs = (remaining_ms / 1000).min(u32::MAX as u64) as u32;

    Ok(Some(EpdgAaaaRecord {
        id,
        slot: EpdgSlotKey {
            mcc_bcd,
            mnc_bcd,
            key_v4,
        },
        epdg_ipv6,
        ttl,
        valid_duration_secs,
        remaining_secs,
        remaining_ms,
        token_protected: token_sha256.is_some(),
        expires_at: millis_to_utc(expires_ms),
        created_at: millis_to_utc(created_ms),
        updated_at: millis_to_utc(updated_ms),
    }))
}

fn hash_token(token: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hasher.finalize().into()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn millis_to_utc(ms: i64) -> DateTime<Utc> {
    DateTime::<Utc>::from_timestamp_millis(ms).unwrap_or_else(Utc::now)
}

#[cfg(test)]
mod tests {
    use super::split_pool_permits;

    #[test]
    fn pool_permits_reserve_most_connections_for_dns() {
        assert_eq!(split_pool_permits(16), (12, 4));
        assert_eq!(split_pool_permits(2), (1, 1));
        assert_eq!(split_pool_permits(5), (4, 1));
        for n in 2..64 {
            let (dns, http) = split_pool_permits(n);
            assert!(dns >= 1 && http >= 1 && dns + http <= n, "pool_max {n}");
        }
    }
}
