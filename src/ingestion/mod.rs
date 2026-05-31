//! Block-range scanner: fetches proxy events via `eth_getLogs` (auto-discovery,
//! no fixed address list required) and assembles `BlockContext` values for
//! the detector pipeline.

use anyhow::Result;
use std::collections::HashMap;
use tracing::{debug, info};
use crate::config::IngestionConfig;
use crate::detection::{
    BlockContext, ParsedLog,
    TOPIC_UPGRADED, TOPIC_ADMIN_CHANGED, TOPIC_BEACON_UPGRADED,
};
use crate::rpc::RpcClient;

/// Scan `[from, to]` and return one `BlockContext` per block that contained
/// at least one proxy-related event.  Blocks with `Upgraded` events also get
/// their full transaction list populated (required by K1).
pub async fn scan_range(
    rpc: &RpcClient,
    cfg: &IngestionConfig,
    from: u64,
    to: u64,
) -> Result<Vec<BlockContext>> {
    let mut contexts: HashMap<u64, BlockContext> = HashMap::new();

    let mut cursor = from;
    while cursor <= to {
        let chunk_end = (cursor + cfg.max_block_range.saturating_sub(1)).min(to);

        for topic in [TOPIC_UPGRADED, TOPIC_ADMIN_CHANGED, TOPIC_BEACON_UPGRADED] {
            // Pass empty address slice → scan all contracts (auto-discovery).
            let raw = rpc.get_logs(cursor, chunk_end, &[], topic).await?;
            for v in &raw {
                match parse_log(v) {
                    Ok(pl) => {
                        contexts
                            .entry(pl.block_number)
                            .or_insert_with(|| BlockContext {
                                block_number: pl.block_number,
                                logs: Vec::new(),
                                transactions: Vec::new(),
                            })
                            .logs
                            .push(pl);
                    }
                    Err(e) => debug!(error = ?e, "skip malformed log"),
                }
            }
        }

        debug!(from = cursor, to = chunk_end, "log chunk done");
        cursor = chunk_end.saturating_add(1);
    }

    // For blocks with Upgraded events, fetch full transaction data (K1 needs it).
    for ctx in contexts.values_mut() {
        let needs_txs = ctx.logs.iter().any(|l| l.topic0 == TOPIC_UPGRADED);
        if needs_txs {
            match rpc.get_block_with_txs(ctx.block_number).await {
                Ok(block) => ctx.transactions = block.transactions,
                Err(e) => debug!(block = ctx.block_number, error = ?e, "get_block_with_txs failed"),
            }
        }
    }

    let mut result: Vec<BlockContext> = contexts.into_values().collect();
    result.sort_by_key(|c| c.block_number);

    info!(from, to, blocks_with_events = result.len(), "range scan complete");
    Ok(result)
}

fn parse_log(v: &serde_json::Value) -> Result<ParsedLog> {
    use anyhow::Context;

    let addr  = v.get("address").and_then(|x| x.as_str()).context("log.address")?;
    let tx    = v.get("transactionHash").and_then(|x| x.as_str()).context("log.transactionHash")?;
    let blk_s = v.get("blockNumber").and_then(|x| x.as_str()).context("log.blockNumber")?;
    let topics = v.get("topics").and_then(|x| x.as_array()).context("log.topics")?;
    let t0    = topics.get(0).and_then(|x| x.as_str()).context("log.topics[0]")?;

    let block_number = crate::rpc::parse_u64_hex(blk_s)?;
    let tx_index = v.get("transactionIndex")
        .and_then(|x| x.as_str())
        .and_then(|s| crate::rpc::parse_u64_hex(s).ok())
        .unwrap_or(0);

    Ok(ParsedLog {
        address:      addr.to_lowercase(),
        tx_hash:      tx.to_lowercase(),
        tx_index,
        topic0:       t0.to_lowercase(),
        topics:       topics.iter().filter_map(|t| t.as_str().map(|s| s.to_lowercase())).collect(),
        block_number,
    })
}
