//! verify-srs-from-ptau — gold-standard KZG SRS provenance check.
//!
//! Confirms that the pinned halo2 KZG SRS is the genuine PSE perpetual-powers-
//! of-tau ceremony output, by comparing it **byte-for-byte** against the public
//! ceremony transcript (`.ptau`). If every τ-power and G2 point matches, the
//! deployer did NOT substitute a toxic-waste file — the pinned SRS IS the
//! ceremony output. This is the strongest provenance check short of re-running
//! phase2 extraction yourself (docs/kzg-srs.md §2).
//!
//! # Why byte-comparison suffices
//!
//! The halo2 `ParamsKZG` file is `[k][g[]][g_lagrange[]][g2][s_g2]` where
//! `g[]` = the secret τ-powers in G1, `g2 = [1]_2`, `s_g2 = [τ]_2`. These ARE
//! the SRS's secret (they encode the trapdoor τ). The ceremony transcript's
//! section 2/3 contain the SAME τ-powers/G2 in the SAME RawBytes (Montgomery)
//! encoding. So:
//!   - `g[]`, `g2`, `s_g2` byte-identical ⟹ the pinned SRS embeds the
//!     ceremony's exact trapdoor-powers. Soundness is then the ceremony's
//!     (1-of-N + beacon), not the deployer's file-swap.
//!   - `g_lagrange` is a deterministic IFFT of `g[]`; its correctness is implied
//!     by the file loading as a valid `ParamsKZG` (`verify-srs`) and by proofs
//!     verifying on-chain (the round-trip tests) — a wrong `g_lagrange` would
//!     make every proof fail to verify, which they do not.
//!
//! # Source
//!
//! Ceremony: https://github.com/privacy-ethereum/perpetualpowersoftau (87
//! participants). The k=23 transcript, beaconed with Ethereum beacon-chain slot
//! 7,325,000 randao (announced on-chain in advance), is published as
//! `ppot_0080_23.ptau` (S3 link in the repo README). The beacon (future,
//! unpredictable Ethereum data) destroys the trapdoor regardless of participant
//! honesty.
//!
//! Usage:
//!   cargo run --release -p zkmist-tools --bin verify-srs-from-ptau -- \
//!       <pinned.bin> <ppot_0080_23.ptau>
//! Exit 0 = all checks pass; non-zero on any mismatch.

use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom};

const CHUNK: usize = 64 * 1024 * 1024; // 64 MiB streaming compare
// Canonical BN254 base field prime Fq in little-endian 32 bytes:
// 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47
const BN254_FQ_LE: [u8; 32] = [
    0x47, 0xfd, 0x7c, 0xd8, 0x16, 0x8c, 0x20, 0x3c, 0x8d, 0xca, 0x71, 0x68, 0x91, 0x6a, 0x81, 0x97,
    0x5d, 0x58, 0x81, 0x81, 0xb6, 0x45, 0x50, 0xb8, 0x29, 0xa0, 0x31, 0xe1, 0x72, 0x4e, 0x64, 0x30,
];

fn die(msg: &str) -> ! {
    eprintln!("❌ {msg}");
    std::process::exit(1);
}

fn stream_sha256(file: &mut std::fs::File) -> String {
    file.seek(SeekFrom::Start(0))
        .unwrap_or_else(|e| die(&format!("seek failed: {e}")));
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .unwrap_or_else(|e| die(&format!("read failed: {e}")));
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    hex::encode(h.finalize())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: verify-srs-from-ptau <pinned-halo2-params.bin> <ceremony.ptau>");
        std::process::exit(2);
    }
    let pin_path = &args[1];
    let ptau_path = &args[2];

    // ── read k + validate exact length of the pinned halo2 file ──
    let mut pin = std::fs::File::open(pin_path)
        .unwrap_or_else(|e| die(&format!("open pinned file '{pin_path}': {e}")));
    let pin_file_size = pin
        .metadata()
        .unwrap_or_else(|e| die(&format!("stat pinned file: {e}")))
        .len();
    let mut u4 = [0u8; 4];
    pin.read_exact(&mut u4)
        .unwrap_or_else(|e| die(&format!("read pinned header: {e}")));
    let k = u32::from_le_bytes(u4);
    if !(8..=28).contains(&k) {
        die(&format!("pinned file k={k} implausible (expected 8..=28)"));
    }
    let n = 1usize << k;
    let g_off = 4usize;
    let g_len = n * 64; // bytes of g[]
    let g2_off = 4 + 2 * g_len; // g[] + g_lagrange[]
    let expected_pin_size = (g2_off + 256) as u64;
    if pin_file_size != expected_pin_size {
        die(&format!(
            "pinned file size mismatch: got {pin_file_size} bytes, expected {expected_pin_size} bytes (4 + 2*2^{k}*64 + 256)"
        ));
    }
    let pin_sha256 = stream_sha256(&mut pin);
    println!(
        "pinned halo2 SRS: k={k}, n=2^{k}={n} ({})",
        path_size(pin_path)
    );
    println!("  SHA-256:        {pin_sha256}");

    // ── parse the .ptau section table ──
    let mut ptau = std::fs::File::open(ptau_path)
        .unwrap_or_else(|e| die(&format!("open .ptau '{ptau_path}': {e}")));
    let mut magic = [0u8; 4];
    ptau.read_exact(&mut magic)
        .unwrap_or_else(|e| die(&format!("read .ptau magic: {e}")));
    if &magic != b"ptau" {
        die("not a snarkjs .ptau file (bad magic)");
    }
    ptau.read_exact(&mut u4)
        .unwrap_or_else(|e| die(&format!("read .ptau version: {e}")));
    let version = u32::from_le_bytes(u4);
    if version != 1 {
        die(&format!("unsupported .ptau version {version} (expected 1)"));
    }
    ptau.read_exact(&mut u4)
        .unwrap_or_else(|e| die(&format!("read .ptau section count: {e}")));
    let nsec = u32::from_le_bytes(u4) as usize;
    if nsec == 0 || nsec > 64 {
        die(&format!("implausible .ptau section count {nsec}"));
    }
    let mut secs: std::collections::BTreeMap<u32, (u64, u64)> = std::collections::BTreeMap::new();
    let mut s8 = [0u8; 8];
    for _ in 0..nsec {
        ptau.read_exact(&mut u4)
            .unwrap_or_else(|e| die(&format!("read section id: {e}")));
        let id = u32::from_le_bytes(u4);
        ptau.read_exact(&mut s8)
            .unwrap_or_else(|e| die(&format!("read section size: {e}")));
        let sz_i64 = i64::from_le_bytes(s8);
        if sz_i64 < 0 {
            die(&format!("negative .ptau section {id} size: {sz_i64}"));
        }
        let sz = sz_i64 as u64;
        let pos = ptau
            .stream_position()
            .unwrap_or_else(|e| die(&format!("stream_position: {e}")));
        secs.insert(id, (pos, sz));
        ptau.seek(SeekFrom::Current(sz_i64))
            .unwrap_or_else(|e| die(&format!("seek past section {id}: {e}")));
    }

    let &(sec1_pos, sec1_sz) = secs.get(&1).unwrap_or_else(|| die("missing .ptau section 1"));
    if sec1_sz < 4 + 32 + 4 {
        die(&format!(".ptau section 1 too small ({sec1_sz} bytes)"));
    }
    ptau.seek(SeekFrom::Start(sec1_pos))
        .unwrap_or_else(|e| die(&format!("seek section 1: {e}")));
    ptau.read_exact(&mut u4)
        .unwrap_or_else(|e| die(&format!("read n8: {e}")));
    let n8 = u32::from_le_bytes(u4) as usize;
    if n8 != 32 {
        die(&format!(
            "unexpected field byte width n8={n8} (expected 32 for BN254)"
        ));
    }
    let mut q = [0u8; 32];
    ptau.read_exact(&mut q)
        .unwrap_or_else(|e| die(&format!("read prime q: {e}")));
    if q != BN254_FQ_LE {
        die("ceremony .ptau prime q does NOT match BN254 Fq");
    }
    ptau.read_exact(&mut u4)
        .unwrap_or_else(|e| die(&format!("read power: {e}")));
    let power = u32::from_le_bytes(u4);
    println!(
        "ceremony .ptau: power={power}, sections={nsec} ({})",
        path_size(ptau_path)
    );
    if power < k {
        die(&format!(
            "ceremony power {power} < pinned k {k}; cannot verify"
        ));
    }

    let &(sec2_pos, sec2_sz) = secs.get(&2).unwrap_or_else(|| die("missing .ptau section 2"));
    let &(sec3_pos, sec3_sz) = secs.get(&3).unwrap_or_else(|| die("missing .ptau section 3"));
    if sec2_sz < g_len as u64 {
        die(&format!(
            ".ptau section 2 too small ({sec2_sz} < {g_len} bytes)"
        ));
    }
    if sec3_sz < 256 {
        die(&format!(
            ".ptau section 3 too small ({sec3_sz} < 256 bytes)"
        ));
    }

    // ── compare g[], g2, s_g2 byte-for-byte (streaming) ──
    println!("\nVerifying pinned SRS == ceremony transcript:");
    let ok_g = cmp(
        "g[]  (τ-G1 powers)",
        &mut pin,
        g_off as u64,
        &mut ptau,
        sec2_pos,
        g_len,
    );
    let ok_g2 = cmp(
        "g2   ([1]_2)",
        &mut pin,
        g2_off as u64,
        &mut ptau,
        sec3_pos,
        128,
    );
    let ok_sg2 = cmp(
        "s_g2 ([τ]_2)",
        &mut pin,
        (g2_off + 128) as u64,
        &mut ptau,
        sec3_pos + 128,
        128,
    );
    println!("  g_lagrange[] ({g_len} B): derived via IFFT from g[]; run `verify-srs` + `RealRoundtrip` to validate");

    println!();
    if ok_g && ok_g2 && ok_sg2 {
        println!("✅✅✅ PROVENANCE CONFIRMED: every τ-power + G2 in the pinned halo2 SRS is");
        println!("   byte-identical to the public beaconed ceremony transcript. The deployer");
        println!("   did NOT substitute a toxic-waste file. Remaining trust = the ceremony");
        println!("   itself (1-of-87 participants OR the beacon honest) — inherent to KZG.");
        std::process::exit(0);
    } else {
        println!("❌ MISMATCH — the pinned SRS is NOT the ceremony transcript. Do NOT use it.");
        std::process::exit(1);
    }
}

/// Streaming byte-comparison of `len` bytes starting at `pin_pos` in `pin`
/// vs `ptau_pos` in `ptau`. Returns true if identical.
fn cmp(
    label: &str,
    pin: &mut std::fs::File,
    pin_pos: u64,
    ptau: &mut std::fs::File,
    ptau_pos: u64,
    len: usize,
) -> bool {
    pin.seek(SeekFrom::Start(pin_pos))
        .unwrap_or_else(|e| die(&format!("seek pin: {e}")));
    ptau.seek(SeekFrom::Start(ptau_pos))
        .unwrap_or_else(|e| die(&format!("seek ptau: {e}")));
    let mut buf_a = vec![0u8; CHUNK.min(len)];
    let mut buf_b = vec![0u8; buf_a.len()];
    let mut done = 0usize;
    while done < len {
        let want = buf_a.len().min(len - done);
        pin.read_exact(&mut buf_a[..want])
            .unwrap_or_else(|e| die(&format!("read pin: {e}")));
        ptau.read_exact(&mut buf_b[..want])
            .unwrap_or_else(|e| die(&format!("read ptau: {e}")));
        if buf_a[..want] != buf_b[..want] {
            for i in 0..want {
                if buf_a[i] != buf_b[i] {
                    eprintln!(
                        "  {label}: ❌ DIFFERS at byte {} (pin={:02x} ptau={:02x})",
                        done + i,
                        buf_a[i],
                        buf_b[i]
                    );
                    return false;
                }
            }
        }
        done += want;
    }
    println!("  {label}: {len} bytes -> ✅ byte-identical");
    true
}

fn path_size(p: &str) -> String {
    let sz = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    if sz >= 1_000_000_000 {
        format!("{:.2} GB", sz as f64 / 1e9)
    } else if sz >= 1_000_000 {
        format!("{:.1} MB", sz as f64 / 1e6)
    } else {
        format!("{sz} B")
    }
}
