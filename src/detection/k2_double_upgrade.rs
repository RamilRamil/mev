//! K2 — `Upgraded` emitted more than once within a single transaction.
//!
//! A legitimate upgrade emits exactly one `Upgraded` event per transaction.
//! Two or more events in the same tx can indicate an implementation slot being
//! overwritten mid-execution, which is a hallmark of CPIMP exploitation.

use anyhow::Result;
use async_trait::async_trait;
use std::collections::HashMap;
use crate::rpc::RpcClient;
use super::{BlockContext, Detector, Finding, TOPIC_UPGRADED};

pub struct K2DoubleUpgrade;

#[async_trait]
impl Detector for K2DoubleUpgrade {
    fn name(&self) -> &str { "K2_DOUBLE_UPGRADED" }

    async fn analyze(&self, ctx: &BlockContext, _rpc: &RpcClient) -> Result<Vec<Finding>> {
        // Count Upgraded events per (proxy, tx) pair.
        let mut counts: HashMap<(&str, &str), u32> = HashMap::new();
        for log in &ctx.logs {
            if log.topic0 == TOPIC_UPGRADED {
                *counts.entry((&log.address, &log.tx_hash)).or_insert(0) += 1;
            }
        }

        let findings = counts
            .into_iter()
            .filter(|(_, n)| *n >= 2)
            .map(|((proxy, tx), n)| Finding {
                block_number: ctx.block_number,
                tx_hash: tx.to_string(),
                proxy_address: Some(proxy.to_string()),
                criterion: "K2",
                detail: format!("Upgraded emitted {} times in the same tx", n),
            })
            .collect();

        Ok(findings)
    }
}
