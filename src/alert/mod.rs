//! Alert output layer.
//!
//! Currently emits structured log lines via `tracing` with target "alert".
//! Future extensions: webhook, Telegram, PagerDuty, etc.

use tracing::warn;
use crate::detection::Finding;

pub fn emit(f: &Finding) {
    warn!(
        target: "alert",
        criterion     = f.criterion,
        block         = f.block_number,
        tx            = %f.tx_hash,
        proxy         = ?f.proxy_address,
        detail        = %f.detail,
        "FINDING",
    );
}
