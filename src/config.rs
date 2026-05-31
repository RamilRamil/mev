use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Deserialize)]
pub struct Config {
    pub rpc_url: String,
    #[serde(default = "default_poll_secs")]
    pub poll_interval_secs: u64,
    #[serde(default)]
    pub ingestion: IngestionConfig,
    /// Optional explicit proxy list. If empty, scanner relies on auto-discovery
    /// via on-chain Upgraded/AdminChanged events.
    #[serde(default)]
    pub proxies: Vec<ProxyEntry>,
}

#[derive(Debug, Deserialize, Default)]
pub struct IngestionConfig {
    /// Path to persist `next_log_block` between runs.
    #[serde(default = "default_state_path")]
    pub state_path: String,
    /// Max block span per `eth_getLogs` request (providers often cap at 2000).
    #[serde(default = "default_max_block_range")]
    pub max_block_range: u64,
    /// If set and state file is missing: start log scan from this block.
    /// Accepts hex (`0x…`) or decimal strings.
    pub from_block: Option<String>,
    /// SQLite database path for storing findings.
    #[serde(default = "default_db_path")]
    pub db_path: String,
}

#[derive(Debug, Deserialize)]
pub struct ProxyEntry {
    pub address: String,
    #[serde(default)]
    pub label: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ScannerState {
    pub next_log_block: u64,
}

fn default_state_path() -> String { "scanner_state.toml".to_string() }
fn default_max_block_range() -> u64 { 2000 }
fn default_poll_secs() -> u64 { 12 }
fn default_db_path() -> String { "findings.db".to_string() }

pub fn load_config(path: &Path) -> Result<Config> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read config {}", path.display()))?;
    toml::from_str(&raw).context("parse config TOML")
}

pub fn load_state(path: &Path) -> Option<ScannerState> {
    let raw = std::fs::read_to_string(path).ok()?;
    toml::from_str(&raw).ok()
}

pub fn save_state(path: &Path, state: &ScannerState) -> Result<()> {
    if let Some(d) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(d)
            .with_context(|| format!("create_dir {}", d.display()))?;
    }
    std::fs::write(path, toml::to_string_pretty(state).context("serialize state")?)
        .with_context(|| format!("write state {}", path.display()))
}

pub fn parse_block_number(s: &str) -> Result<u64> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).context("parse block hex")
    } else {
        t.parse::<u64>().context("parse block decimal")
    }
}
