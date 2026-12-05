//! ZKMist CLI helper functions.
//!
//! Path resolution, address/key parsing, display formatting, manifest helpers,
//! and eligibility list loading.

use std::io::{self, Write};
use std::path::PathBuf;

use indicatif::{ProgressBar, ProgressStyle};
use tiny_keccak::{Hasher as KeccakHasher, Keccak};

use crate::constants::*;
use crate::types::Manifest;

// ── Path helpers ─────────────────────────────────────────────────────────

pub fn zkmist_dir() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(ZKMIST_DIR_NAME)
}

pub fn eligibility_dir() -> PathBuf {
    zkmist_dir().join(ELIGIBILITY_DIR_NAME)
}

pub fn manifest_path() -> PathBuf {
    eligibility_dir().join("manifest.json")
}

pub fn proofs_dir() -> PathBuf {
    zkmist_dir().join(PROOFS_DIR_NAME)
}

/// Proof cache path for a specific address. Stores the Merkle proof data
/// (root, siblings, path_indices) so subsequent `prove` calls skip tree building.
/// ~900 bytes per file instead of ~8.6 GB for a full tree cache.
pub fn proof_cache_path(addr: &[u8; 20]) -> PathBuf {
    proofs_dir().join(format!("{}.bin", hex::encode(addr)))
}

/// Path for cached file hashes (legacy name, no longer actively used).
pub fn _guest_hash_path() -> PathBuf {
    zkmist_dir().join("guest.sha256")
}

/// Locate the Foundry project directory (`contracts/`, the dir holding
/// `foundry.toml`) used by `zkmist verify` to run the real on-chain
/// `Halo2Verifier` via `forge test` in a local EVM (revm).
///
/// Search order:
///   1. Walk upward from the current working directory for `contracts/foundry.toml`.
///   2. Fall back to the compile-time workspace path (`<cli crate>/../contracts`).
///
/// Returns an error with install guidance if neither exists — `verify` requires
/// the source tree (cloned with `--recursive`), unlike `submit`/`prove` which
/// ship in the standalone release binary.
pub fn find_contracts_dir() -> Result<PathBuf, String> {
    // 1. Walk up from cwd looking for `contracts/foundry.toml`.
    let mut dir = std::env::current_dir().map_err(|e| format!("current_dir: {e}"))?;
    loop {
        if dir.join("contracts").join("foundry.toml").exists() {
            return Ok(dir.join("contracts"));
        }
        match dir.parent() {
            Some(p) => dir = p.to_path_buf(),
            None => break,
        }
    }

    // 2. Compile-time fallback: `<cli crate>/../contracts`.
    let fallback = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("contracts");
    if fallback.join("foundry.toml").exists() {
        return Ok(fallback);
    }

    Err(
        "Could not locate the Foundry project (contracts/foundry.toml). `zkmist verify` \
         runs the on-chain Halo2Verifier via `forge test`, so it needs the zkmist source \
         tree (cloned with --recursive). Clone the repo and run from inside it, or check \
         a proof on-chain with `zkmist submit`. \
         Install Foundry: https://book.getfoundry.sh/getting-started/installation"
            .to_string(),
    )
}

// ── Address / key helpers ────────────────────────────────────────────────

/// Parse a hex Ethereum address (with or without 0x prefix) into 20 bytes.
pub fn parse_address(s: &str) -> Result<[u8; 20], String> {
    let hex_str = s.strip_prefix("0x").unwrap_or(s);
    if hex_str.len() != 40 {
        return Err(format!(
            "Invalid address length: {} (expected 40 hex chars)",
            hex_str.len()
        ));
    }
    let mut addr = [0u8; 20];
    hex::decode_to_slice(hex_str, &mut addr)
        .map_err(|e| format!("Invalid hex in address '{}': {}", s, e))?;
    Ok(addr)
}

/// Parse an Ethereum address string and validate its EIP-55 checksum.
///
/// EIP-55 mixed-case encoding provides a lightweight integrity check:
/// the hex characters are mixed upper/lowercase based on the Keccak-256 hash
/// of the lowercase address. A single typo in the address will almost
/// certainly fail this check.
///
/// All-lowercase or all-uppercase addresses are accepted without checksum
/// validation (per EIP-55 spec).
pub fn validate_address_checksum(addr_str: &str) -> Result<[u8; 20], String> {
    let hex_part = addr_str.strip_prefix("0x").unwrap_or(addr_str);
    let addr = parse_address(addr_str)?;

    // All lowercase or all uppercase hex is valid without checksum
    if hex_part == hex_part.to_lowercase() || hex_part == hex_part.to_uppercase() {
        return Ok(addr);
    }

    // Mixed case → validate EIP-55 checksum
    let mut hasher = Keccak::v256();
    hasher.update(hex_part.to_lowercase().as_bytes());
    let mut hash = [0u8; 32];
    hasher.finalize(&mut hash);

    for (i, c) in hex_part.chars().enumerate() {
        if c.is_ascii_digit() {
            continue;
        }
        let hash_byte = hash[i / 2];
        let hash_nibble = if i % 2 == 0 {
            hash_byte >> 4
        } else {
            hash_byte & 0x0f
        };
        if c.is_ascii_uppercase() && hash_nibble < 8 {
            return Err(format!(
                "Invalid EIP-55 checksum for address '{}'. \
                 Check the address carefully — a typo could send tokens to the wrong address.",
                addr_str
            ));
        }
        if c.is_ascii_lowercase() && hash_nibble >= 8 {
            return Err(format!(
                "Invalid EIP-55 checksum for address '{}'. \
                 Check the address carefully — a typo could send tokens to the wrong address.",
                addr_str
            ));
        }
    }

    Ok(addr)
}

/// Read a hex-encoded private key from hidden input.
pub fn read_private_key() -> Result<[u8; 32], String> {
    eprint!("Private key (hidden): ");
    io::stderr().flush().ok();
    let input = zeroize::Zeroizing::new(
        rpassword::read_password().map_err(|e| format!("Failed to read input: {}", e))?,
    );
    let trimmed = input.trim();
    let hex_str = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex_str.len() != 64 {
        return Err(format!(
            "Invalid private key length: {} hex chars (expected 64)",
            hex_str.len()
        ));
    }
    let mut key = [0u8; 32];
    hex::decode_to_slice(hex_str, &mut key)
        .map_err(|e| format!("Invalid hex in private key: {}", e))?;
    Ok(key)
}

/// Read a hex-encoded private key from a file.
/// The file should contain a 64-character hex string (with or without 0x prefix).
///
/// ⚠️ Opens the file once and checks metadata on the open handle (closing
/// stat→open TOCTOU), rejecting world-readable/accessible files on Unix.
pub fn read_private_key_from_file(path: &str) -> Result<[u8; 32], String> {
    use std::io::Read;

    let mut file = std::fs::File::open(path)
        .map_err(|e| format!("Failed to read key file '{}': {}", path, e))?;
    let metadata = file
        .metadata()
        .map_err(|e| format!("Failed to stat key file '{}': {}", path, e))?;
    if !metadata.is_file() {
        return Err(format!("Key file '{}' is not a regular file", path));
    }

    // Check file permissions (Unix only).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode();
        if mode & 0o007 != 0 {
            return Err(format!(
                "Key file '{}' is world-readable/accessible (mode={:o}). \
                 Restrict permissions: chmod 600 {}",
                path,
                mode & 0o777,
                path
            ));
        }
        if mode & 0o070 != 0 {
            eprintln!(
                "      ⚠️  WARNING: Key file '{}' is group-accessible (mode={:o}). \
                 Recommend: chmod 600 {}",
                path,
                mode & 0o777,
                path
            );
        }
    }

    let mut content = zeroize::Zeroizing::new(String::new());
    file.read_to_string(&mut content)
        .map_err(|e| format!("Failed to read key file '{}': {}", path, e))?;
    let trimmed = content.trim();
    let hex_str = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex_str.len() != 64 {
        return Err(format!(
            "Invalid private key length in file: {} hex chars (expected 64)",
            hex_str.len()
        ));
    }
    let mut key = [0u8; 32];
    hex::decode_to_slice(hex_str, &mut key)
        .map_err(|e| format!("Invalid hex in private key file: {}", e))?;
    Ok(key)
}

/// Read a recipient address from input with EIP-55 checksum validation.
pub fn read_recipient_address() -> Result<[u8; 20], String> {
    eprint!("Recipient address: ");
    io::stderr().flush().ok();
    let mut input = String::new();
    io::stdin()
        .read_line(&mut input)
        .map_err(|e| format!("Failed to read input: {}", e))?;
    let addr = validate_address_checksum(input.trim())?;
    if addr == [0u8; 20] {
        return Err("Recipient cannot be the zero address. Tokens would be burned.".to_string());
    }
    Ok(addr)
}

/// Derive Ethereum address from a secp256k1 private key using Keccak-256.
///
/// Uses `tiny-keccak` (same crate as the guest program) to ensure identical
/// address derivation. ⚠️ This is Keccak-256 (original NIST submission), NOT
/// NIST SHA3-256 — they produce different outputs.
pub fn derive_address(key: &[u8; 32]) -> Result<[u8; 20], String> {
    use k256::ecdsa::{SigningKey, VerifyingKey};

    let sk = SigningKey::from_slice(key).map_err(|e| format!("Invalid private key: {}", e))?;
    let vk: &VerifyingKey = sk.verifying_key();
    let point = vk.to_encoded_point(false);
    let pubkey_bytes = point.as_bytes();
    // Uncompressed point: 0x04 + 32 bytes X + 32 bytes Y = 65 bytes
    let mut hasher = Keccak::v256();
    hasher.update(&pubkey_bytes[1..65]);
    let mut hash = [0u8; 32];
    hasher.finalize(&mut hash);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..32]);
    Ok(addr)
}

// ── Display helpers ──────────────────────────────────────────────────────

pub fn format_address(addr: &[u8; 20]) -> String {
    format!("0x{}", hex::encode(addr))
}

pub fn format_bytes32(b: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(b))
}

pub fn timestamp_string() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    format!("{}", now.as_secs())
}

pub fn format_deadline(timestamp: u64) -> String {
    // Unix epoch to approximate UTC date string (no chrono dependency needed).
    let days = (timestamp / 86400) as i64;
    let (year, month, day) = days_to_ymd(days);
    let secs = (timestamp % 86400) as u32;
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        year, month, day, h, m, s
    )
}

/// Convert days since Unix epoch to (year, month, day).
pub fn days_to_ymd(mut days: i64) -> (i64, u32, u32) {
    // Shift to era starting March 1, year 0 (simplifies month arithmetic).
    days += 719468; // days from year 0 to 1970-03-01
    let era = (if days >= 0 { days } else { days - 146096 }) / 146097;
    let doe = days - era * 146097; // day of era [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // year of era [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // day of year [0, 365]
    let mp = (5 * doy + 2) / 153; // month index from March [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // day [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // month [1, 12]
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

/// Build a progress bar styled for ZKMist.
pub fn progress_bar(total: u64, msg: &str) -> ProgressBar {
    let pb = ProgressBar::new(total);
    pb.set_style(
        ProgressStyle::with_template(&format!(
            "{{msg}} {{bar:40.cyan/blue}} {{pos}}/{{len}} ({}) ETA: {{eta}}",
            msg
        ))
        .expect("valid template")
        .progress_chars("█▓░"),
    );
    pb
}

// ── Eligibility list ─────────────────────────────────────────────────────

/// Load addresses from eligibility CSV files.
///
/// Validates that the list is sorted (required for binary search in `cmd_prove`).
/// An unsorted list indicates a corrupted or tampered download.
///
/// Note: For the full 64M addresses, this loads ~1.2 GB into memory.
/// A future optimization could memory-map the files and perform binary
/// search directly on the mapped data, but the current approach is simpler
/// and the memory is needed anyway for streaming tree construction.
pub fn load_eligibility_list() -> Result<Vec<[u8; 20]>, String> {
    let dir = eligibility_dir();
    if !dir.exists() {
        return Err(format!(
            "Eligibility list not found. Run `zkmist fetch` first.\n\
             Expected directory: {}",
            dir.display()
        ));
    }

    let mut addresses = Vec::new();
    let mut csv_files: Vec<_> = std::fs::read_dir(&dir)
        .map_err(|e| format!("Failed to read eligibility dir: {}", e))?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().is_some_and(|ext| ext == "csv"))
        .map(|e| e.path())
        .collect();
    csv_files.sort();

    for path in &csv_files {
        let file = std::fs::File::open(path)
            .map_err(|e| format!("Failed to open {}: {}", path.display(), e))?;
        let reader = std::io::BufReader::new(file);
        use std::io::BufRead;

        for line_res in reader.lines() {
            let line_str = line_res
                .map_err(|e| format!("Failed to read line from {}: {}", path.display(), e))?;
            let line = line_str.trim();
            if line.is_empty() || line.starts_with("address") || line.starts_with("qualified") {
                continue; // skip header
            }
            let addr = parse_address(line)?;
            addresses.push(addr);
        }
    }

    if addresses.is_empty() {
        return Err("Eligibility list is empty. No addresses found.".to_string());
    }

    let max_leaves = 1usize << zkmist_merkle_tree::TREE_DEPTH;
    if addresses.len() > max_leaves {
        return Err(format!(
            "Eligibility list has {} addresses, exceeding TREE_DEPTH={} capacity ({}).",
            addresses.len(),
            zkmist_merkle_tree::TREE_DEPTH,
            max_leaves
        ));
    }

    // Validate strictly increasing order (no unsorted entries or duplicates).
    for i in 1..addresses.len() {
        if addresses[i] <= addresses[i - 1] {
            return Err(format!(
                "Eligibility list is not strictly sorted/unique (violation at index {}). \
                 This could indicate a corrupted or tampered download. \
                 Run `zkmist fetch` to re-download.",
                i
            ));
        }
    }

    Ok(addresses)
}

// ── Memory-efficient eligibility check ──────────────────────────────────

fn is_header_or_empty(line: &str) -> bool {
    line.is_empty() || line.starts_with("address") || line.starts_with("qualified")
}

/// Peek the first and last valid address of a sorted CSV shard without decoding
/// every intermediate line. Returns `Ok(None)` if the shard has no address rows.
fn peek_shard_bounds(path: &std::path::Path) -> Result<Option<([u8; 20], [u8; 20])>, String> {
    use std::io::{BufRead, Read, Seek, SeekFrom};

    let mut file = std::fs::File::open(path)
        .map_err(|e| format!("Failed to open {}: {}", path.display(), e))?;
    let len = file
        .metadata()
        .map_err(|e| format!("Failed to stat {}: {}", path.display(), e))?
        .len();

    let mut first: Option<[u8; 20]> = None;
    {
        let reader = std::io::BufReader::new(&file);
        for line_res in reader.lines() {
            let line_str = line_res
                .map_err(|e| format!("Failed to read line from {}: {}", path.display(), e))?;
            let line = line_str.trim();
            if is_header_or_empty(line) {
                continue;
            }
            first = Some(parse_address(line)?);
            break;
        }
    }

    let first = match first {
        Some(a) => a,
        None => return Ok(None),
    };

    // Read up to the last 4 KiB to extract the last non-empty address line.
    let tail_len = len.min(4096);
    file.seek(SeekFrom::End(-(tail_len as i64)))
        .map_err(|e| format!("Failed to seek {}: {}", path.display(), e))?;
    let mut tail = Vec::with_capacity(tail_len as usize);
    file.read_to_end(&mut tail)
        .map_err(|e| format!("Failed to read tail of {}: {}", path.display(), e))?;
    let tail_str = String::from_utf8_lossy(&tail);
    for line in tail_str.lines().rev() {
        let trimmed = line.trim();
        if is_header_or_empty(trimmed) {
            continue;
        }
        let last = parse_address(trimmed)?;
        return Ok(Some((first, last)));
    }

    Ok(Some((first, first)))
}

/// Count address lines in a CSV file quickly without hex-decoding every row.
fn count_shard_addresses(path: &std::path::Path) -> Result<usize, String> {
    use std::io::BufRead;
    let file = std::fs::File::open(path)
        .map_err(|e| format!("Failed to open {}: {}", path.display(), e))?;
    let mut reader = std::io::BufReader::with_capacity(256 * 1024, file);
    let mut line = String::new();
    let mut count = 0usize;
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("Failed to read line from {}: {}", path.display(), e))?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if !is_header_or_empty(trimmed) {
            count += 1;
        }
    }
    Ok(count)
}

/// Check if an address is eligible by searching through CSV files one at a time.
///
/// Peeks only the first and last address of each shard (~O(1) per file), and
/// only loads/binary-searches the single shard whose `[first, last]` range
/// encloses `target`. When `manifest.json` is present, verifies every expected
/// shard exists so an interrupted `zkmist fetch` fails loudly instead of
/// reporting a false-negative `NOT ELIGIBLE`.
pub fn check_address_in_files(target: &[u8; 20]) -> Result<Option<usize>, String> {
    let dir = eligibility_dir();
    if !dir.exists() {
        return Err(format!(
            "Eligibility list not found. Run `zkmist fetch` first.\n\
             Expected directory: {}",
            dir.display()
        ));
    }

    let csv_files: Vec<PathBuf> = if let Some(manifest) = load_manifest()? {
        if !manifest.files.is_empty() {
            let mut paths = Vec::with_capacity(manifest.files.len());
            for entry in &manifest.files {
                let p = dir.join(&entry.file);
                if !p.exists() {
                    return Err(format!(
                        "Eligibility shard '{}' is missing (incomplete download). Run `zkmist fetch` to resume.",
                        entry.file
                    ));
                }
                paths.push(p);
            }
            paths.sort();
            paths
        } else {
            Vec::new()
        }
    } else {
        let mut paths: Vec<_> = std::fs::read_dir(&dir)
            .map_err(|e| format!("Failed to read eligibility dir: {}", e))?
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|ext| ext == "csv"))
            .map(|e| e.path())
            .collect();
        paths.sort();
        paths
    };

    if csv_files.is_empty() {
        return Err("No CSV files found in eligibility directory. Run `zkmist fetch`.".to_string());
    }

    let mut global_offset = 0usize;

    for path in &csv_files {
        let Some((first, last)) = peek_shard_bounds(path)? else {
            continue;
        };
        if first > last {
            return Err(format!(
                "Eligibility shard '{}' is not sorted. Run `zkmist fetch` to re-download.",
                path.display()
            ));
        }

        // Range check: skip file if target falls outside its address range.
        if *target < first || *target > last {
            global_offset += count_shard_addresses(path)?;
            continue;
        }

        let addrs = load_addresses_from_file(path)?;
        for i in 1..addrs.len() {
            if addrs[i] <= addrs[i - 1] {
                return Err(format!(
                    "Eligibility shard '{}' is not strictly sorted/unique (index {}).",
                    path.display(),
                    i
                ));
            }
        }

        match addrs.binary_search(target) {
            Ok(local_idx) => return Ok(Some(global_offset + local_idx)),
            Err(_) => return Ok(None),
        }
    }

    Ok(None)
}

/// Load addresses from a single CSV file.
///
/// Returns addresses in file order (assumed sorted by the eligibility pipeline).
/// Skips header lines starting with "address" or "qualified", and empty lines.
fn load_addresses_from_file(path: &std::path::Path) -> Result<Vec<[u8; 20]>, String> {
    let file = std::fs::File::open(path)
        .map_err(|e| format!("Failed to open {}: {}", path.display(), e))?;
    let reader = std::io::BufReader::new(file);
    use std::io::BufRead;

    let mut addresses = Vec::new();
    for line_res in reader.lines() {
        let line_str =
            line_res.map_err(|e| format!("Failed to read line from {}: {}", path.display(), e))?;
        let line = line_str.trim();
        if line.is_empty() || line.starts_with("address") || line.starts_with("qualified") {
            continue;
        }
        addresses.push(parse_address(line)?);
    }
    Ok(addresses)
}

// ── Manifest helpers ─────────────────────────────────────────────────────

/// Load and parse the manifest.json from the eligibility directory.
pub fn load_manifest() -> Result<Option<Manifest>, String> {
    let path = manifest_path();
    if !path.exists() {
        return Ok(None);
    }
    let json =
        std::fs::read_to_string(&path).map_err(|e| format!("Failed to read manifest: {}", e))?;
    let manifest: Manifest =
        serde_json::from_str(&json).map_err(|e| format!("Failed to parse manifest: {}", e))?;
    Ok(Some(manifest))
}

/// Extract the expected merkle root bytes from a manifest.
pub fn manifest_root(manifest: &Manifest) -> Result<[u8; 32], String> {
    let hex_str = manifest
        .merkle_root
        .strip_prefix("0x")
        .unwrap_or(&manifest.merkle_root);
    let bytes =
        hex::decode(hex_str).map_err(|e| format!("Invalid merkle root in manifest: {}", e))?;
    if bytes.len() != 32 {
        return Err(format!(
            "Invalid merkle root length in manifest: {} bytes",
            bytes.len()
        ));
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&bytes);
    Ok(root)
}

/// Verify that a computed root matches the manifest's expected root.
pub fn verify_root_against_manifest(root: &[u8; 32], manifest: &Manifest) -> Result<(), String> {
    let expected = manifest_root(manifest)?;
    if *root != expected {
        return Err(format!(
            "Merkle root mismatch!\n  Computed: {}\n  Manifest: {}\n  \
             The eligibility list may be corrupted or incomplete. Run `zkmist fetch` to re-download.",
            format_bytes32(root),
            format_bytes32(&expected)
        ));
    }
    Ok(())
}
