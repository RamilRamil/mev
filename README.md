# cpimp-scanner

Ethereum MEV / CPIMP attack detector.

Monitors on-chain proxy events to detect **Create-Plus-Initialize Manipulation Pattern (CPIMP)** attacks and related proxy exploitation techniques. Scans historical blocks and polls new ones in real time.

## How it works

On every block range the scanner:
1. Fetches all EIP-1967 proxy events (`Upgraded`, `AdminChanged`, `BeaconUpgraded`) network-wide — no fixed address list required.
2. For blocks with `Upgraded` events, also fetches full transaction data.
3. Runs each registered detector against the assembled `BlockContext`.
4. Persists findings to SQLite and emits structured log alerts.

## Detectors

| ID | Name | What it catches |
|----|------|-----------------|
| K1 | `K1_INIT_HIJACK` | `initialize()` called by a different address than the proxy deployer in the same block — the core CPIMP signal |
| K2 | `K2_DOUBLE_UPGRADED` | `Upgraded` emitted ≥ 2 times within a single transaction |
| K3 | `K3_SLOT_SHADOW` | EIP-1967 implementation slot and legacy OpenZeppelin slot point to different addresses |

## Setup

```toml
# config.toml
rpc_url            = "https://eth-mainnet.g.alchemy.com/v2/YOUR_KEY"
poll_interval_secs = 12   # one Ethereum slot

[ingestion]
state_path    = "scanner_state.toml"  # persists next_log_block between runs
max_block_range = 2000                # max blocks per eth_getLogs call
db_path       = "findings.db"        # SQLite output
# from_block = "21000000"            # uncomment to backfill from a specific block
```

```bash
cargo build --release
./target/release/cpimp_scanner config.toml
```

Findings are written to `findings.db` and printed to stderr as structured JSON logs with `target=alert`.

To filter only alerts:
```bash
RUST_LOG=alert=warn ./target/release/cpimp_scanner config.toml
```

## Adding a new detector

### 1. Create the detector file

```
src/detection/k4_your_detector.rs
```

```rust
use anyhow::Result;
use async_trait::async_trait;
use crate::rpc::RpcClient;
use super::{BlockContext, Detector, Finding};

pub struct K4YourDetector;

#[async_trait]
impl Detector for K4YourDetector {
    fn name(&self) -> &str { "K4_YOUR_DETECTOR" }

    async fn analyze(&self, ctx: &BlockContext, rpc: &RpcClient) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();

        // ctx.logs       — all proxy-related logs for this block
        // ctx.transactions — full tx list (populated when Upgraded events exist)
        // rpc            — live RPC access for any additional queries

        // ... detection logic ...

        Ok(findings)
    }
}
```

### 2. Register the module

In `src/detection/mod.rs`, add:
```rust
pub mod k4_your_detector;
```

### 3. Add to the pipeline

In `src/main.rs`, add one line to the `detectors` vector:
```rust
let detectors: Vec<Box<dyn Detector>> = vec![
    Box::new(K1InitHijack),
    Box::new(K2DoubleUpgrade),
    Box::new(K3SlotShadow),
    Box::new(K4YourDetector),  // <-- add here
];
```

That's it. The new detector automatically receives every block context, its findings are persisted to SQLite, and alerts are emitted through the same alert layer.

## Architecture

```
main.rs
  └─ run_scan()
       ├─ ingestion::scan_range()     — eth_getLogs + eth_getBlockByNumber
       └─ for each BlockContext:
            ├─ K1InitHijack::analyze()
            ├─ K2DoubleUpgrade::analyze()
            ├─ K3SlotShadow::analyze()
            └─ ... any future detectors
                 └─ findings → alert::emit() + storage::store()
```

### Data flow

```
RPC provider
    │
    ▼
ingestion/mod.rs        — assembles BlockContext (logs + transactions)
    │
    ▼
detection/mod.rs        — Detector trait, Finding, BlockContext types
    ├── k1_init_hijack
    ├── k2_double_upgrade
    └── k3_slot_shadow
    │
    ▼
storage/mod.rs          — SQLite (findings.db)
alert/mod.rs            — structured tracing logs
```

## Roadmap

- [ ] K4: mempool front-run detection (WebSocket pending tx subscription)
- [ ] EIP-1167 minimal proxy (clone) detection via bytecode pattern
- [ ] `debug_traceBlock` support for factory-deployed proxy coverage (archive node)
- [ ] Webhook / Telegram alert output in `alert/mod.rs`
- [ ] Dune Analytics / CSV export for historical analysis
