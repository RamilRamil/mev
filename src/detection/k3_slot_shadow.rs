//! K3 — EIP-1967 implementation slot and legacy OpenZeppelin slot point to different addresses.
//!
//! Some exploits exploit the difference between the standard EIP-1967 slot and the older
//! `org.zeppelinos.proxy.implementation` slot to shadow the real implementation and redirect
//! delegatecall to attacker-controlled code.  A healthy proxy should have at most one of
//! these slots set, and if both are set they must agree.

use anyhow::Result;
use async_trait::async_trait;
use crate::rpc::RpcClient;
use super::{BlockContext, Detector, Finding, TOPIC_UPGRADED};

const EIP1967_IMPL_SLOT: &str =
    "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
const LEGACY_OZ_IMPL_SLOT: &str =
    "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3";

pub struct K3SlotShadow;

#[async_trait]
impl Detector for K3SlotShadow {
    fn name(&self) -> &str { "K3_SLOT_SHADOW" }

    async fn analyze(&self, ctx: &BlockContext, rpc: &RpcClient) -> Result<Vec<Finding>> {
        // Collect unique proxy addresses seen in this block via Upgraded events.
        let mut proxies: Vec<String> = ctx.logs
            .iter()
            .filter(|l| l.topic0 == TOPIC_UPGRADED)
            .map(|l| l.address.clone())
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .collect();

        let mut findings = Vec::new();
        for proxy in &proxies {
            let eip_word = rpc.get_storage_at(proxy, EIP1967_IMPL_SLOT).await?;
            let leg_word = rpc.get_storage_at(proxy, LEGACY_OZ_IMPL_SLOT).await?;

            let eip_impl = word_to_addr(&eip_word);
            let leg_impl = word_to_addr(&leg_word);

            if let (Some(a), Some(b)) = (&eip_impl, &leg_impl) {
                if a != b {
                    findings.push(Finding {
                        block_number: ctx.block_number,
                        tx_hash: String::new(),
                        proxy_address: Some(proxy.clone()),
                        criterion: "K3",
                        detail: format!(
                            "impl slot mismatch: EIP-1967={} legacy-OZ={}",
                            a, b
                        ),
                    });
                }
            }
        }

        Ok(findings)
    }
}

/// Extract a 20-byte address from a 32-byte storage word (right-aligned).
/// Returns `None` if the slot is zero / empty.
fn word_to_addr(word_hex: &str) -> Option<String> {
    let s = word_hex.trim_start_matches("0x");
    let bytes = hex::decode(s).ok()?;
    // Pad to 32 bytes if short
    let start = bytes.len().saturating_sub(20);
    let tail = &bytes[start..];
    if tail.iter().all(|&b| b == 0) { return None; }
    Some(format!("0x{}", hex::encode(tail)))
}
