//! K1 — initialize() called by someone other than the proxy deployer in the same block.
//!
//! Detection logic:
//!   1. Find every `Upgraded` event in the block → gives us (proxy_addr, deployment_tx_hash).
//!   2. Look up that deployment tx in the full block → `tx.from` = deployer / operator.
//!   3. Scan every other tx in the block for calls to `proxy_addr` matching a known
//!      `initialize(…)` 4-byte selector where `tx.from != deployer`.
//!
//! Limitation: factory-deployed proxies where the creation is an internal call will show
//! `tx.from = factory_caller`. This is still a useful signal and avoids false negatives
//! that would arise from requiring `tx.to == None`. Archive-node `debug_traceBlock`
//! would be needed for full internal-call coverage (tracked as future work).

use anyhow::Result;
use async_trait::async_trait;
use std::collections::HashMap;
use crate::rpc::RpcClient;
use super::{BlockContext, Detector, Finding, TOPIC_UPGRADED};

/// 4-byte selectors for common `initialize(…)` variants.
/// Extend this list as new proxy patterns are encountered.
const INIT_SELECTORS: &[&str] = &[
    "8129fc1c", // initialize()
    "4cd88b76", // initialize(string,string)
    "1459457a", // initialize(address,address,address,address,address)
    "c4d66de8", // initialize(address)
    "d1f57989", // initialize(address,address)
    "485cc955", // initialize(address,address)  — common variant
];

pub struct K1InitHijack;

#[async_trait]
impl Detector for K1InitHijack {
    fn name(&self) -> &str { "K1_INIT_HIJACK" }

    async fn analyze(&self, ctx: &BlockContext, _rpc: &RpcClient) -> Result<Vec<Finding>> {
        if ctx.transactions.is_empty() {
            return Ok(vec![]);
        }

        // Step 1 – for each Upgraded event, record which tx (and therefore which `from`)
        //          deployed/operates the proxy.
        //          proxy_address -> deployer_address
        let mut proxy_deployer: HashMap<String, String> = HashMap::new();
        for log in &ctx.logs {
            if log.topic0 == TOPIC_UPGRADED {
                if let Some(tx) = ctx.transactions.iter().find(|t| t.hash == log.tx_hash) {
                    proxy_deployer.entry(log.address.clone()).or_insert_with(|| tx.from.clone());
                }
            }
        }

        if proxy_deployer.is_empty() {
            return Ok(vec![]);
        }

        // Step 2 – find initialize() calls to those proxies by a non-deployer.
        let mut findings = Vec::new();
        for tx in &ctx.transactions {
            let Some(ref to) = tx.to else { continue };
            let Some(deployer) = proxy_deployer.get(to) else { continue };

            let input = tx.input.trim_start_matches("0x");
            if input.len() < 8 { continue; }
            let selector = &input[..8];

            if INIT_SELECTORS.contains(&selector) && tx.from != *deployer {
                findings.push(Finding {
                    block_number: ctx.block_number,
                    tx_hash: tx.hash.clone(),
                    proxy_address: Some(to.clone()),
                    criterion: "K1",
                    detail: format!(
                        "initialize() called by {} but deployer is {} (tx_index={})",
                        tx.from, deployer, tx.transaction_index
                    ),
                });
            }
        }

        Ok(findings)
    }
}
