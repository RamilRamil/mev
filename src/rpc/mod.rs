use anyhow::{Context, Result};
use reqwest::Client;
use serde_json::{json, Value};

pub struct RpcClient {
    client: Client,
    url: String,
}

impl RpcClient {
    pub fn new(url: impl Into<String>) -> Self {
        Self { client: Client::new(), url: url.into() }
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value> {
        let body = json!({
            "jsonrpc": "2.0",
            "id":      1,
            "method":  method,
            "params":  params,
        });
        let resp = self.client.post(&self.url).json(&body).send().await
            .context("HTTP POST RPC")?;
        let v: Value = resp.json().await.context("parse RPC JSON")?;
        if let Some(err) = v.get("error") {
            anyhow::bail!("RPC error: {}", err);
        }
        v.get("result").cloned().context("RPC missing result")
    }

    pub async fn block_number(&self) -> Result<u64> {
        let r = self.call("eth_blockNumber", json!([])).await?;
        parse_u64_hex(r.as_str().context("blockNumber not string")?)
    }

    /// `eth_getLogs` without address filter when `addresses` is empty (auto-discovery).
    pub async fn get_logs(
        &self,
        from: u64,
        to: u64,
        addresses: &[String],
        topic0: &str,
    ) -> Result<Vec<Value>> {
        let mut filter = json!({
            "fromBlock": hex(from),
            "toBlock":   hex(to),
            "topics":    [topic0],
        });
        if !addresses.is_empty() {
            filter["address"] = json!(addresses);
        }
        let r = self.call("eth_getLogs", json!([filter])).await?;
        Ok(r.as_array().context("getLogs not array")?.clone())
    }

    pub async fn get_storage_at(&self, address: &str, slot: &str) -> Result<String> {
        let r = self.call("eth_getStorageAt", json!([address, slot, "latest"])).await?;
        r.as_str().map(String::from).context("getStorageAt not string")
    }

    /// Fetch a block with full transaction objects.
    pub async fn get_block_with_txs(&self, block_number: u64) -> Result<RpcBlock> {
        let r = self.call("eth_getBlockByNumber", json!([hex(block_number), true])).await?;
        parse_block(&r)
    }
}

// ── Types ─────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct RpcBlock {
    pub number: u64,
    pub transactions: Vec<RpcTransaction>,
}

#[derive(Debug, Clone)]
pub struct RpcTransaction {
    pub hash: String,
    pub from: String,
    /// `None` for contract-creation transactions.
    pub to: Option<String>,
    pub input: String,
    pub transaction_index: u64,
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn hex(n: u64) -> String { format!("0x{:x}", n) }

pub fn parse_u64_hex(s: &str) -> Result<u64> {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).context("parse hex u64")
}

fn parse_block(v: &Value) -> Result<RpcBlock> {
    let num_s = v.get("number").and_then(|x| x.as_str()).context("block.number")?;
    let number = parse_u64_hex(num_s)?;

    let raw_txs = v.get("transactions").and_then(|x| x.as_array())
        .context("block.transactions")?;

    let mut transactions = Vec::with_capacity(raw_txs.len());
    for tx in raw_txs {
        let hash  = str_field(tx, "hash")?.to_lowercase();
        let from  = str_field(tx, "from")?.to_lowercase();
        let to    = tx.get("to").and_then(|x| x.as_str()).map(|s| s.to_lowercase());
        let input = tx.get("input").and_then(|x| x.as_str())
            .unwrap_or("0x").to_lowercase();
        let tx_idx = tx.get("transactionIndex").and_then(|x| x.as_str())
            .and_then(|s| parse_u64_hex(s).ok())
            .unwrap_or(0);

        transactions.push(RpcTransaction { hash, from, to, input, transaction_index: tx_idx });
    }

    Ok(RpcBlock { number, transactions })
}

fn str_field<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v.get(key).and_then(|x| x.as_str())
        .with_context(|| format!("tx.{} missing", key))
}
