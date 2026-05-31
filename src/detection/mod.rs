use anyhow::Result;
use async_trait::async_trait;
use crate::rpc::{RpcClient, RpcTransaction};

pub mod k1_init_hijack;
pub mod k2_double_upgrade;
pub mod k3_slot_shadow;

// ── Shared EIP-1967 / OZ event topics ────────────────────────────────────────

pub const TOPIC_UPGRADED: &str =
    "0xbc7cd75a20ee27fd9adebab32041f755214dbc6bffa90cc0225b39da2e5c2d3b";
pub const TOPIC_ADMIN_CHANGED: &str =
    "0x7e644d79422f17c01e4894b5f4f588d331ebfa28653d42ae832dc59e38c9798f";
pub const TOPIC_BEACON_UPGRADED: &str =
    "0x1cf3b03a1f409c601bba7fd501402b2d78d736d0807702bbd895050617ef817b";

// ── Core types ────────────────────────────────────────────────────────────────

/// A decoded Ethereum log entry.
#[derive(Debug, Clone)]
pub struct ParsedLog {
    pub address: String,
    pub tx_hash: String,
    pub tx_index: u64,
    pub topic0: String,
    pub topics: Vec<String>,
    pub block_number: u64,
}

/// All data available for one block, passed to every detector.
#[derive(Debug, Clone)]
pub struct BlockContext {
    pub block_number: u64,
    pub logs: Vec<ParsedLog>,
    /// Full transaction list; populated only for blocks that contain proxy events.
    pub transactions: Vec<RpcTransaction>,
}

/// One suspicious event raised by a detector.
#[derive(Debug, Clone)]
pub struct Finding {
    pub block_number: u64,
    pub tx_hash: String,
    pub proxy_address: Option<String>,
    /// Short identifier, e.g. "K1", "K2", "K3".
    pub criterion: &'static str,
    pub detail: String,
}

// ── Detector trait ────────────────────────────────────────────────────────────

/// Every detection module implements this trait.
/// Add a new detector by implementing this and registering it in `main.rs`.
#[async_trait]
pub trait Detector: Send + Sync {
    fn name(&self) -> &str;
    async fn analyze(&self, ctx: &BlockContext, rpc: &RpcClient) -> Result<Vec<Finding>>;
}
