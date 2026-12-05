//! Deployer-side KZG SRS verification tool.
//!
//! Answers: "I downloaded a params file (or extracted one from the PSE
//! perpetual-powers-of-tau ceremony) — is it genuine, is it k=23, and what do
//! I paste into `cli/src/constants.rs`?"
//!
//! Usage:
//!   cargo run --release -p zkmist-tools --bin verify-srs -- \
//!       path/to/params-A.bin [path/to/params-B.bin ...]
//!
//! For each file it prints: file size, SHA-256, the embedded `k`, `n = 2^k`,
//! and the G1 power count. It asserts the file's `k` equals the pinned SRS k
//! (23 — the universal PSE perpetual-powers-of-tau ceremony SRS; this is NOT
//! the circuit k, which is 21 — see [`EXPECTED_K`]). When given two or more
//! files, it asserts they are BYTE-IDENTICAL (same digest AND same k) —
//! that is the strongest cross-check available without re-running phase2
//! extraction yourself (which is the gold standard — see docs/kzg-srs.md §2).
//!
//! This is the deployer-side complement to the claimant-side `download.rs`
//! (which verifies a *pinned* hash). Here there is no pinned hash yet — this
//! tool COMPUTES the hash you will pin.
//!
//! The file is read via the EXACT same `ParamsKZG::<Bn256>::read` the prover
//! uses (`cli/src/halo2_prover_axiom.rs`), so anything this tool accepts, the prover
//! accepts, and vice versa. It does NOT generate or trust any hash from
//! anywhere — every digest it prints is computed from the bytes you give it.

use std::io::BufReader;
use std::path::PathBuf;

use halo2_proofs::poly::kzg::commitment::ParamsKZG;
use sha2::{Digest, Sha256};

#[path = "srs_guard.rs"]
mod srs_guard;

/// Expected `k` of the pinned KZG SRS file: the **universal** PSE
/// perpetual-powers-of-tau ceremony SRS at k=23 (the file pinned by
/// `KZG_SRS_URL` / `KZG_SRS_SHA256` in `cli/src/constants.rs`).
///
/// This is NOT the circuit k. The axiom claim circuit runs at k=21
/// (`AXIOM_CIRCUIT_K` in `cli/src/halo2_prover_axiom.rs`); the ceremony SRS is
/// *universal* — one k=23 transcript serves every circuit up to k=23, so the
/// invariant the prover enforces is `srs_k (23) >= circuit_k (21)`, NOT
/// equality. Do not "fix" this to 21: a k=21 file would still serve the
/// circuit, but the pinned production SRS is the k=23 ceremony transcript
/// (provenance byte-confirmed against the public beacon by
/// `verify-srs-from-ptau`), and `verify-srs` exists to confirm a candidate
/// file IS that k=23 transcript.
const EXPECTED_K: u32 = 23;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut files: Vec<PathBuf> = Vec::new();
    let mut expect_k: u32 = EXPECTED_K;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--params-file" => {
                if i + 1 >= args.len() {
                    eprintln!("--params-file requires a path");
                    std::process::exit(1);
                }
                files.push(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--expect-k" => {
                if i + 1 >= args.len() {
                    eprintln!("--expect-k requires a value (e.g. --expect-k 23)");
                    std::process::exit(1);
                }
                expect_k = match args[i + 1].parse() {
                    Ok(k) => k,
                    Err(_) => {
                        eprintln!(
                            "invalid --expect-k value '{}' (expected a u32)",
                            args[i + 1]
                        );
                        std::process::exit(1);
                    }
                };
                i += 2;
            }
            "--help" | "-h" => {
                eprintln!(
                    "Usage: verify-srs [--params-file] <file.bin> [<file2.bin> ...] [--expect-k N]"
                );
                eprintln!();
                eprintln!("  Verifies halo2 KZG params file(s): prints SHA-256, k, n=2^k, G1");
                eprintln!(
                    "  count; asserts k == {} (expected SRS k). With 2+ files, asserts they",
                    EXPECTED_K
                );
                eprintln!(
                    "  are byte-identical (the cross-check). Prints the constants.rs snippet."
                );
                return;
            }
            other if other.starts_with('-') => {
                eprintln!("Unknown option: {}", other);
                std::process::exit(1);
            }
            // Bare positional args are also accepted as file paths.
            _ => {
                files.push(PathBuf::from(&args[i]));
                i += 1;
            }
        }
    }

    if files.is_empty() {
        eprintln!("No params file given.");
        eprintln!("Usage: verify-srs <file.bin> [<file2.bin> ...]");
        eprintln!();
        eprintln!("This tool verifies a downloaded/extracted KZG SRS file. See the procedure");
        eprintln!("in docs/kzg-srs.md §2 for how to OBTAIN the file first (PSE perpetual");
        eprintln!(
            "powers-of-tau phase2 extraction at k={}, or a reputable pre-built file).",
            EXPECTED_K
        );
        std::process::exit(1);
    }

    eprintln!("╔════════════════════════════════════════════════════════════╗");
    eprintln!("║  ZKMist KZG SRS Verifier (deployer-side)                   ║");
    eprintln!("╚════════════════════════════════════════════════════════════╝");
    eprintln!();

    let mut digests: Vec<(PathBuf, String, u32)> = Vec::new();
    let mut any_k_mismatch = false;

    for path in &files {
        eprintln!(
            "── {} ──────────────────────────────────────────",
            path.display()
        );

        // 1. Stream raw bytes for SHA-256 and check header + trailing bytes.
        let file_size = std::fs::metadata(path)
            .unwrap_or_else(|e| {
                eprintln!("  ❌ cannot stat file: {}", e);
                std::process::exit(1);
            })
            .len();
        let size_mb = file_size as f64 / (1024.0 * 1024.0);
        let digest_hex: String = {
            use std::io::Read as _;
            let mut f = std::fs::File::open(path).unwrap_or_else(|e| {
                eprintln!("  ❌ cannot open file: {}", e);
                std::process::exit(1);
            });
            let mut h = Sha256::new();
            let mut buf = [0u8; 65536];
            loop {
                let n = f.read(&mut buf).unwrap_or_else(|e| {
                    eprintln!("  ❌ read failed: {}", e);
                    std::process::exit(1);
                });
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            h.finalize().iter().map(|b| format!("{:02x}", b)).collect()
        };
        eprintln!("  file size:    {:.1} MiB ({} bytes)", size_mb, file_size);
        eprintln!("  SHA-256:      {}", digest_hex);

        // 2. Pre-flight: peek header k before ParamsKZG::read and verify no trailing garbage.
        let mut consumed_bytes = 0u64;
        let params = {
            use std::io::{Read as _, Seek as _, SeekFrom};
            let label = path.display().to_string();
            let mut f = std::fs::File::open(path).unwrap_or_else(|e| {
                eprintln!("  ❌ cannot open file: {}", e);
                std::process::exit(1);
            });
            let mut hdr = [0u8; 4];
            if let Err(e) = f.read_exact(&mut hdr) {
                eprintln!("  ❌ failed to read 4-byte k header: {e}");
                any_k_mismatch = true;
                eprintln!();
                continue;
            }
            let k_hdr = u32::from_le_bytes(hdr);
            if let Err(e) = srs_guard::check_params_k(k_hdr, file_size, &label) {
                eprintln!("  ❌ {}", e);
                eprintln!(
                    "     (refused before ParamsKZG::read — it would have allocated huge memory)"
                );
                any_k_mismatch = true;
                eprintln!();
                continue;
            }
            f.seek(SeekFrom::Start(0)).unwrap();
            let mut reader = BufReader::new(f);
            let res = ParamsKZG::<halo2curves::bn256::Bn256>::read(&mut reader)
                .map_err(|e| e.to_string());
            if res.is_ok() {
                consumed_bytes = reader.stream_position().unwrap_or(0);
            }
            res
        };
        let params = match params {
            Ok(p) => p,
            Err(e) => {
                eprintln!("  ❌ not a valid halo2 KZG params file: {}", e);
                eprintln!("     (ParamsKZG::<Bn256>::read rejected it — the prover would too)");
                any_k_mismatch = true;
                eprintln!();
                continue;
            }
        };

        use halo2_proofs::poly::commitment::{Params as _, ParamsProver as _};

        // 3. Sanity: a genuine halo2 params file has exactly 2^k G1 points.
        // (We do not separately verify that `read` consumed the whole file:
        // recomputing the consumed length would require re-reading, and halo2
        // reads a fixed structure — header + g1 vector + g2 + s — so the g1
        // count check below is the effective trailing-garbage guard.)

        let k = params.k();
        let n: u64 = 1u64 << k;
        let g1_count = params.get_g().len();
        eprintln!("  k:            {}  (n = 2^k = {} rows)", k, n);
        eprintln!("  G1 points:    {}  (expected = {} = 2^k)", g1_count, n);

        if consumed_bytes != file_size {
            eprintln!(
                "  ❌ Trailing/unexpected byte count: ParamsKZG::read consumed {consumed_bytes} B, file is {file_size} B"
            );
            any_k_mismatch = true;
        }

        if k == expect_k {
            eprintln!(
                "  k check:      ✅ k={} matches expected SRS k (universal ceremony transcript)",
                k
            );
        } else {
            eprintln!(
                "  k check:      ❌ k={} does NOT match the expected SRS k={}",
                k, expect_k
            );
            eprintln!(
                "    The pinned production SRS is the k={} universal PSE ceremony transcript.",
                expect_k
            );
            if k < 21 {
                eprintln!(
                    "    (k={} is ALSO too small for the k=21/k=23 claim circuit — it cannot serve proofs.)",
                    k
                );
            } else {
                eprintln!(
                    "    (The deployed mainnet Halo2Verifier expects k=23; pass --expect-k to"
                );
                eprintln!("     verify a different target, or truncate-srs to downsize.)");
            }
            any_k_mismatch = true;
        }

        // Sanity: a genuine halo2 params file has exactly 2^k G1 points.
        if g1_count != n as usize {
            eprintln!(
                "  ⚠️  G1 count {} != 2^k = {} — file is malformed or truncated",
                g1_count, n
            );
            any_k_mismatch = true;
        }

        eprintln!();
        digests.push((path.clone(), digest_hex, k));
    }

    if digests.is_empty() {
        eprintln!("❌ No file parsed successfully as a halo2 params file.");
        eprintln!("   The prover reads the file with ParamsKZG::<Bn256>::read (PSE git fork");
        eprintln!("   KZG format). See docs/kzg-srs.md §2.");
        std::process::exit(2);
    }

    // ── Cross-check: if 2+ files, assert byte-identical (same digest + same k). ──
    if digests.len() >= 2 {
        eprintln!(
            "── Cross-check ({} files) ──────────────────────────────",
            digests.len()
        );
        let (_, ref_digest, ref_k) = &digests[0];
        let mut all_match = true;
        for (path, digest, k) in digests.iter().skip(1) {
            let same = digest == ref_digest && *k == *ref_k;
            eprintln!(
                "  {} {} (digest {}, k={})",
                if same {
                    "✅ identical to first"
                } else {
                    "❌ DIFFERS from first"
                },
                path.display(),
                &digest[..16],
                k
            );
            if !same {
                all_match = false;
            }
        }
        if all_match {
            eprintln!("  All files are BYTE-IDENTICAL (same SHA-256 + same k).");
            eprintln!("  This is the practical cross-check: two independent");
            eprintln!("  downloads/extractions agree. The gold standard is");
            eprintln!("  independent phase2 extraction — see docs/kzg-srs.md §2.1.");
        } else {
            eprintln!();
            eprintln!("  ❌ Files differ. Do NOT pin any of them yet. Re-download or");
            eprintln!("     re-extract; a mismatch means at least one source is wrong.");
            std::process::exit(2);
        }
        eprintln!();
    }

    if any_k_mismatch {
        eprintln!("❌ One or more files failed verification. Fix before pinning.");
        std::process::exit(2);
    }
    let (ref_path, ref_digest, ref_k) = &digests[0];
    if *ref_k != expect_k {
        eprintln!(
            "❌ Primary file k={} does not match the expected SRS k={}",
            ref_k, expect_k
        );
        std::process::exit(2);
    }

    // ── Ready-to-paste constants.rs snippet (only printed on full success). ──
    eprintln!(
        "── constants.rs snippet (from {}) ────────────────────",
        ref_path.display()
    );
    eprintln!();
    println!("// cli/src/constants.rs — KZG SRS trust root");
    println!(
        "pub const KZG_SRS_URL: &str = \"https://<YOUR-HOST>/params-k{}.bin\";",
        ref_k
    );
    println!("pub const KZG_SRS_SHA256: &str = \"{}\";", ref_digest);
    eprintln!();
    eprintln!("  Replace <YOUR-HOST> with the URL you publish the file at");
    eprintln!("  (GitHub Release asset or IPFS — see docs/kzg-srs.md §2.3).");
    eprintln!("  Then rebuild + run the readiness checker:");
    eprintln!("    cargo build --release -p zkmist-cli");
    eprintln!("    cargo run -p zkmist-tools --bin readiness   # [1d/8] -> ✅");
    eprintln!();
    eprintln!("✅ SRS verified. Paste the snippet above into cli/src/constants.rs.");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression guard: `EXPECTED_K` is the **SRS** k of the pinned universal
    /// PSE perpetual-powers-of-tau ceremony transcript (k=23) — NOT the axiom
    /// circuit k. The circuit runs at k=21 (`AXIOM_CIRCUIT_K` in
    /// `cli/src/halo2_prover_axiom.rs`); the universal ceremony SRS only needs
    /// `srs_k >= circuit_k`.
    ///
    /// A prior revision documented this constant as "Production circuit k …
    /// MUST match `CIRCUIT_K` (=23)" and referenced the DELETED
    /// `cli/src/halo2_prover.rs`, conflating the SRS k with the circuit k and
    /// (worse) printing "k=N matches CIRCUIT_K" to deployers — implying the
    /// circuit runs at k=23 when it actually runs at k=21. This test pins the
    /// value so a future "fix" to 21 (the circuit k) trips it, and locks the
    /// `srs_k >= circuit_k` invariant the prover (`load_srs_axiom`) relies on.
    #[test]
    fn expected_k_is_the_universal_srs_k_not_the_circuit_k() {
        assert_eq!(
            EXPECTED_K, 23,
            "EXPECTED_K is the universal ceremony SRS k, not the circuit k"
        );
        // Hard-coded mirror of `AXIOM_CIRCUIT_K` (it lives in another crate,
        // `zkmist-cli`, which this tools crate cannot depend on without a
        // cycle). If the circuit k ever moves ABOVE 23 the pinned k=23 SRS is
        // too small — both this test and `load_srs_axiom`'s
        // `srs_k < circuit_k` check must be revisited in lockstep.
        const AXIOM_CIRCUIT_K: u32 = 21;
        // Constant-condition tripwire, evaluated at COMPILE time via an inline
        // `const { assert!(..) }` block (clippy's fix for
        // `assertions_on_constants`, since both operands are `const`). If the
        // mirrored circuit k ever exceeds the pinned k=23 SRS the BUILD fails
        // here — in lockstep with `load_srs_axiom`'s `srs_k < circuit_k`
        // runtime check.
        const {
            assert!(
                EXPECTED_K >= AXIOM_CIRCUIT_K,
                "universal SRS k must be >= circuit k (else it cannot serve the circuit)"
            );
        };
    }
}
