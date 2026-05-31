//! SQLite-backed persistence for findings.
//!
//! Schema is created automatically on first run.  Each (block, tx_hash, criterion)
//! triple is stored at most once (unique constraint).

use anyhow::{Context, Result};
use sqlx::{SqlitePool, sqlite::SqliteConnectOptions};
use std::str::FromStr;
use crate::detection::Finding;

pub struct Storage {
    pool: SqlitePool,
}

impl Storage {
    pub async fn open(path: &str) -> Result<Self> {
        let opts = SqliteConnectOptions::from_str(&format!("sqlite:{}", path))
            .context("SQLite connection options")?
            .create_if_missing(true);
        let pool = SqlitePool::connect_with(opts).await
            .with_context(|| format!("open SQLite db at {}", path))?;
        let storage = Self { pool };
        storage.migrate().await?;
        Ok(storage)
    }

    async fn migrate(&self) -> Result<()> {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS findings (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                block_number  INTEGER NOT NULL,
                tx_hash       TEXT    NOT NULL,
                proxy_address TEXT,
                criterion     TEXT    NOT NULL,
                detail        TEXT    NOT NULL,
                detected_at   TEXT    NOT NULL DEFAULT (datetime('now'))
            );
            CREATE UNIQUE INDEX IF NOT EXISTS ux_findings
                ON findings (block_number, tx_hash, criterion);",
        )
        .execute(&self.pool)
        .await
        .context("SQLite migration")?;
        Ok(())
    }

    /// Persist a finding.  Silently ignores duplicates (same block/tx/criterion).
    pub async fn store(&self, f: &Finding) -> Result<()> {
        sqlx::query(
            "INSERT OR IGNORE INTO findings
                (block_number, tx_hash, proxy_address, criterion, detail)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(f.block_number as i64)
        .bind(&f.tx_hash)
        .bind(&f.proxy_address)
        .bind(f.criterion)
        .bind(&f.detail)
        .execute(&self.pool)
        .await
        .context("insert finding")?;
        Ok(())
    }
}
