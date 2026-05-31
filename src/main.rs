//! cpimp-scanner — MEV / CPIMP attack detector for Ethereum.

use anyhow::{Context, Result};
use std::path::Path;
use tracing::{info, warn};

mod alert;
mod config;
mod detection;
mod ingestion;
mod rpc;
mod storage;

use config::{load_config, load_state, save_state, parse_block_number, ScannerState};
use detection::{
    Detector,
    k1_init_hijack::K1InitHijack,
    k2_double_upgrade::K2DoubleUpgrade,
    k3_slot_shadow::K3SlotShadow,
};
use rpc::RpcClient;
use storage::Storage;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let config_path = std::env::args().nth(1).unwrap_or_else(|| "config.toml".to_string());
    let cfg = load_config(Path::new(&config_path))
        .with_context(|| format!("load config from {}", config_path))?;

    let state_path = Path::new(&cfg.ingestion.state_path).to_path_buf();
    let rpc = RpcClient::new(&cfg.rpc_url);
    let storage = Storage::open(&cfg.ingestion.db_path).await?;

    // ── Detector pipeline ─────────────────────────────────────────────────────
    // Add new detectors here; order determines execution order per block.
    let detectors: Vec<Box<dyn Detector>> = vec![
        Box::new(K1InitHijack),
        Box::new(K2DoubleUpgrade),
        Box::new(K3SlotShadow),
    ];

    let head = rpc.block_number().await?;

    let mut next_block = if let Some(st) = load_state(&state_path) {
        st.next_log_block
    } else if let Some(ref fb) = cfg.ingestion.from_block {
        parse_block_number(fb)?
    } else {
        head.saturating_add(1)
    };

    info!(
        poll_secs    = cfg.poll_interval_secs,
        next_block,
        head,
        detectors    = detectors.len(),
        db           = %cfg.ingestion.db_path,
        "cpimp-scanner started",
    );

    // ── Initial backfill ──────────────────────────────────────────────────────
    next_block = run_scan(&rpc, &cfg.ingestion, &detectors, &storage, next_block, head).await?;
    save_state(&state_path, &ScannerState { next_log_block: next_block })?;

    // ── Poll loop ─────────────────────────────────────────────────────────────
    let mut last_block = head;
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(cfg.poll_interval_secs)).await;

        let block = match rpc.block_number().await {
            Ok(b) => b,
            Err(e) => { warn!(error = ?e, "eth_blockNumber failed, retrying"); continue; }
        };

        if block > last_block {
            next_block = run_scan(
                &rpc, &cfg.ingestion, &detectors, &storage, next_block, block,
            ).await?;
            save_state(&state_path, &ScannerState { next_log_block: next_block })?;
            last_block = block;
        }
    }
}

/// Scan `[from, to]`, run detectors, persist and alert on findings.
/// Returns `to + 1` (the next block to scan on the following call).
async fn run_scan(
    rpc: &RpcClient,
    ing: &config::IngestionConfig,
    detectors: &[Box<dyn Detector>],
    storage: &Storage,
    from: u64,
    to: u64,
) -> Result<u64> {
    if from > to {
        return Ok(from);
    }

    let contexts = ingestion::scan_range(rpc, ing, from, to).await?;

    for ctx in &contexts {
        for detector in detectors {
            match detector.analyze(ctx, rpc).await {
                Ok(findings) => {
                    for finding in findings {
                        alert::emit(&finding);
                        if let Err(e) = storage.store(&finding).await {
                            warn!(error = ?e, "failed to persist finding");
                        }
                    }
                }
                Err(e) => warn!(
                    detector = detector.name(),
                    block    = ctx.block_number,
                    error    = ?e,
                    "detector error"
                ),
            }
        }
    }

    Ok(to.saturating_add(1))
}
