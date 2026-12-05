//! On-chain monitoring for deployed ZKMist contracts.
//!
//! Polls the ZKMAirdrop contract on Base and reports:
//!   - Total claims, claims remaining
//!   - Total supply, burned tokens
//!   - Claim window status
//!   - Anomaly detection (surge, supply mismatch)
//!
//! Usage:
//!   cargo run -p zkmist-tools --features monitoring --bin monitor -- <airdrop_address> [OPTIONS]
//!
//! Options:
//!   --rpc <url>        RPC URL (default: https://mainnet.base.org)
//!   --interval <secs>  Polling interval in seconds (default: 60)
//!   --once             Run once and exit (default: continuous)

use alloy::eips::BlockId;
use alloy::network::Ethereum;
use alloy::primitives::{Address, U256};
use alloy::providers::{Provider, ProviderBuilder};
use alloy::sol;

sol! {
    #[sol(rpc)]
    interface IZKMMonitor {
        function totalClaims() external view returns (uint256);
        function claimsRemaining() external view returns (uint256);
        function isClaimWindowOpen() external view returns (bool);
        function isClaimed(bytes32 nullifier) external view returns (bool);
        function token() external view returns (address);
        function CLAIM_AMOUNT() external view returns (uint256);
        function MAX_CLAIMS() external view returns (uint256);
        function merkleRoot() external view returns (bytes32);
    }
}

sol! {
    #[sol(rpc)]
    interface IZKMTokenMonitor {
        function totalSupply() external view returns (uint256);
        function minter() external view returns (address);
        function MAX_SUPPLY() external view returns (uint256);
    }
}

const DEFAULT_RPC: &str = "https://mainnet.base.org";
const EXPECTED_CHAIN_ID: u64 = 8453;
const CLAIM_AMOUNT_ZKM: u128 = 10_000;
const WEI_PER_ZKM: u128 = 1_000_000_000_000_000_000;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 || args[1] == "--help" || args[1] == "-h" {
        eprintln!("ZKMist On-Chain Monitor");
        eprintln!();
        eprintln!("Usage: monitor <airdrop_address> [OPTIONS]");
        eprintln!();
        eprintln!("Options:");
        eprintln!("  --rpc <url>        RPC URL (default: {})", DEFAULT_RPC);
        eprintln!("  --interval <secs>  Polling interval (default: 60)");
        eprintln!("  --once             Run once and exit");
        eprintln!();
        eprintln!("Example:");
        eprintln!("  monitor 0x1234...5678 --rpc https://mainnet.base.org --interval 30");
        std::process::exit(0);
    }

    let airdrop_addr: Address = args[1]
        .parse()
        .unwrap_or_else(|e| panic!("Invalid address '{}': {}", args[1], e));

    let mut rpc_url = DEFAULT_RPC.to_string();
    let mut interval_secs: u64 = 60;
    let mut once = false;

    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--rpc" => {
                rpc_url = args.get(i + 1).cloned().unwrap_or_else(|| {
                    eprintln!("--rpc requires a URL");
                    std::process::exit(1);
                });
                i += 2;
            }
            "--interval" => {
                let v = args.get(i + 1).unwrap_or_else(|| {
                    eprintln!("--interval requires a value (seconds)");
                    std::process::exit(1);
                });
                interval_secs = v.parse().unwrap_or_else(|_| {
                    eprintln!("invalid --interval value '{v}' (expected seconds)");
                    std::process::exit(1);
                });
                if interval_secs == 0 {
                    eprintln!("--interval must be >= 1 second");
                    std::process::exit(1);
                }
                i += 2;
            }
            "--once" => {
                once = true;
                i += 1;
            }
            _ => {
                eprintln!("Unknown option: {}", args[i]);
                std::process::exit(1);
            }
        }
    }

    let rt = tokio::runtime::Runtime::new().unwrap();

    rt.block_on(async move {
        let url: reqwest::Url = rpc_url.parse().expect("Invalid RPC URL");
        let provider = ProviderBuilder::new().connect_http(url);

        match provider.get_chain_id().await {
            Ok(cid) if cid != EXPECTED_CHAIN_ID => {
                eprintln!(
                    "⚠️  WARNING: connected RPC chain_id={cid} (expected Base {EXPECTED_CHAIN_ID})"
                );
            }
            Err(e) => {
                eprintln!("⚠️  WARNING: could not query RPC chain_id: {e}");
            }
            _ => {}
        }

        eprintln!("╔══════════════════════════════════════════════════╗");
        eprintln!("║  ZKMist On-Chain Monitor                         ║");
        eprintln!("╚══════════════════════════════════════════════════╝");
        eprintln!("  Airdrop:  {}", airdrop_addr);
        eprintln!("  RPC:      {}", rpc_url);
        eprintln!("  Interval: {}s", interval_secs);
        eprintln!();

        // `None` until the first successful poll establishes a baseline.
        // Using `Option` (rather than `prev_claims > 0` as the "first poll?"
        // guard) is what makes the delta correct when monitoring starts BEFORE
        // any claims exist: `total_claims` is legitimately 0 at launch, so a
        // bare `> 0` guard stays false across every pre-claim poll AND the
        // first poll that finally sees claims — silently reporting a 0 delta
        // (and missing the `> 10_000` surge detector) for the interval in
        // which claims first arrive. A dedicated first-poll flag decouples
        // "have we polled before" from "is the baseline nonzero".
        let mut prev_claims: Option<u64> = None;

        let mut had_once_error = false;
        loop {
            match poll_state(&provider, airdrop_addr).await {
                Ok(state) => {
                    let claims_delta = prev_claims
                        .map(|p| state.total_claims.saturating_sub(p))
                        .unwrap_or(0);
                    prev_claims = Some(state.total_claims);

                    let supply_zkm_f64 =
                        state.on_chain_supply_wei.to::<u128>() as f64 / (WEI_PER_ZKM as f64);
                    let timestamp = chrono_now();
                    eprintln!(
                        "[{}] block={} claims={} remaining={} supply={:.1}M ZKM status={}",
                        timestamp,
                        state.block_number,
                        state.total_claims,
                        state.claims_remaining,
                        supply_zkm_f64 / 1e6,
                        if state.is_open {
                            "OPEN"
                        } else if state.total_claims >= 1_000_000 {
                            "CAP"
                        } else {
                            "CLOSED"
                        },
                    );

                    if claims_delta > 0 {
                        eprintln!("  ↳ {} new claims this interval", claims_delta);
                    }

                    if claims_delta > 10_000 {
                        eprintln!("  ⚠️  ALERT: >10,000 claims in one interval (surge detected)");
                    }

                    // Exact wei comparison (no 10^18 integer division truncation)
                    // at a single pinned block (no cross-block race).
                    let expected_supply_wei = U256::from(state.total_claims)
                        * U256::from(CLAIM_AMOUNT_ZKM)
                        * U256::from(WEI_PER_ZKM);
                    if state.on_chain_supply_wei > expected_supply_wei {
                        eprintln!(
                            "  ⚠️  ALERT: over-mint detected! on-chain={} wei > expected={} wei",
                            state.on_chain_supply_wei, expected_supply_wei
                        );
                    } else if state.on_chain_supply_wei < expected_supply_wei {
                        let burned_wei = expected_supply_wei - state.on_chain_supply_wei;
                        let burned_zkm = burned_wei / U256::from(WEI_PER_ZKM);
                        eprintln!(
                            "  ℹ️  {} ZKM ({} wei) burned so far (minted {} ZKM)",
                            burned_zkm,
                            burned_wei,
                            state.total_claims as u128 * CLAIM_AMOUNT_ZKM
                        );
                    }
                }
                Err(e) => {
                    eprintln!("[{}] ⚠️  Poll failed: {}", chrono_now(), e);
                    if once {
                        had_once_error = true;
                    }
                }
            }

            if once {
                if had_once_error {
                    std::process::exit(1);
                }
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs(interval_secs)).await;
        }
    });
}

struct ChainState {
    block_number: u64,
    total_claims: u64,
    claims_remaining: u64,
    is_open: bool,
    on_chain_supply_wei: U256,
}

async fn poll_state<P>(provider: &P, airdrop_addr: Address) -> Result<ChainState, String>
where
    P: Provider<Ethereum> + Clone,
{
    let block_number = provider
        .get_block_number()
        .await
        .map_err(|e| format!("get_block_number: {}", e))?;
    let block_id = BlockId::number(block_number);

    let airdrop = IZKMMonitor::new(airdrop_addr, provider.clone());

    let c_claims = airdrop.totalClaims().block(block_id);
    let c_rem = airdrop.claimsRemaining().block(block_id);
    let c_open = airdrop.isClaimWindowOpen().block(block_id);
    let c_token = airdrop.token().block(block_id);
    let (total_claims_res, claims_remaining_res, is_open_res, token_addr_res) =
        tokio::join!(c_claims.call(), c_rem.call(), c_open.call(), c_token.call());

    let total_claims_u256 = total_claims_res.map_err(|e| format!("totalClaims: {}", e))?;
    let total_claims: u64 = total_claims_u256
        .try_into()
        .map_err(|e: alloy::primitives::ruint::FromUintError<u64>| format!("overflow: {}", e))?;

    let claims_remaining_u256 =
        claims_remaining_res.map_err(|e| format!("claimsRemaining: {}", e))?;
    let claims_remaining: u64 = claims_remaining_u256
        .try_into()
        .map_err(|e: alloy::primitives::ruint::FromUintError<u64>| format!("overflow: {}", e))?;

    let is_open = is_open_res.map_err(|e| format!("isClaimWindowOpen: {}", e))?;
    let token_addr = token_addr_res.map_err(|e| format!("token: {}", e))?;

    let token = IZKMTokenMonitor::new(token_addr, provider.clone());
    let supply_wei = token
        .totalSupply()
        .block(block_id)
        .call()
        .await
        .map_err(|e| format!("totalSupply: {}", e))?;

    Ok(ChainState {
        block_number,
        total_claims,
        claims_remaining,
        is_open,
        on_chain_supply_wei: supply_wei,
    })
}

/// Simple timestamp without chrono dependency.
fn chrono_now() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs();
    let days = (secs / 86400) as i64;
    let (y, m, d) = days_to_ymd(days);
    let s = (secs % 86400) as u32;
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        y,
        m,
        d,
        s / 3600,
        (s % 3600) / 60,
        s % 60
    )
}

fn days_to_ymd(mut days: i64) -> (i64, u32, u32) {
    days += 719468;
    let era = (if days >= 0 { days } else { days - 146096 }) / 146097;
    let doe = days - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}
