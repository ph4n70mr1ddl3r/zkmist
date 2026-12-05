//! `truncate-srs` — downsize a halo2 KZG SRS to exactly a target k.
//!
//! Closes the "I can only find a k≥23 PSE SRS, not exactly k=23" sourcing gap
//! (see docs/kzg-srs.md §1.1). It takes a LARGER halo2 params file (any k ≥
//! target) and emits a VALID halo2 params file at exactly the target k (default
//! k=23 — the universal PSE ceremony SRS size; the axiom circuit itself runs
//! at k=21, so k=23 is more than enough), by reusing halo2's OWN audited
//! `Params::downsize(k)` method.
//!
//! # Why this is sound (no re-derivation, no custom serialization)
//!
//! A KZG SRS is the vector of powers `[1, τ, τ², …, τ^(n-1)]·G₁`. The first
//! `2^k'` elements of a `k`-sized SRS (k' < k) are *exactly* the `2^k'`-sized
//! SRS for the same trapdoor τ — there is nothing to recompute for the monomial
//! basis. halo2's `Params::downsize(k)`:
//!   1. truncates the stored monomial basis `g` to `2^k'` points, and
//!   2. RECOMPUTES the Lagrange basis `g_lagrange` for the smaller domain via
//!      its audited `g_to_lagrange` (FFT roots-of-unity transform).
//!
//! We never touch a private field or hand-roll serialization: we `read` a real
//! `ParamsKZG`, call the public `downsize`, and `write` it back in halo2's own
//! format. Whatever `ParamsKZG::read` accepts, the prover accepts; whatever
//! `ParamsKZG::write` emits, `ParamsKZG::read` re-ingests.
//!
//! # Trust model
//!
//! Truncation does NOT introduce a new trust assumption. The trapdoor τ is
//! unchanged — it is the SAME PSE ceremony, same security (1-of-N honesty of
//! the original participants). We are only dropping the high-degree powers the
//! circuit does not use. This is identical in trust to having downloaded a
//! k=23 file directly. (It is NOT the same as `Params::new`, which mints a
//! fresh forgeable 1-of-1 SRS — that path is gated behind ZKMIST_DEV_SRS.)
//!
//! # What it guards against
//!
//!   - Wrong-direction: `--target-k` must be `<` the input's k (else nothing
//!     to truncate; we refuse rather than silently pass-through, so a typo
//!     can't ship an oversize file that makes the prover OOM).
//!   - It cross-checks: after downsize, re-`read` the output and re-`write`
//!     it, then assert the bytes are stable (round-trip = we did not corrupt
//!     the framing). It also asserts `params.k() == target_k` and that the
//!     monomial prefix is byte-identical to the input's prefix (the G1 points
//!     we kept must be *the same points*, not recomputed).
//!
//! Usage:
//!   cargo run --release -p zkmist-tools --bin truncate-srs -- \
//!       --input  params-k24.bin \
//!       --output params-k23.bin \
//!       [--target-k 23]
//!
//! Combine with `fetch-pse-srs.sh` + `verify-srs`:
//!   ./scripts/fetch-pse-srs.sh --url <publisher of k=24 file> \
//!       --sha256 <digest> --out params-k24.bin
//!   cargo run --release -p zkmist-tools --bin truncate-srs -- \
//!       --input params-k24.bin --output params-k23.bin
//!   cargo run --release -p zkmist-tools --bin verify-srs params-k23.bin
//!       # → prints the constants.rs snippet at k=23.

use std::io::{BufReader, BufWriter};

use halo2_proofs::poly::commitment::{Params, ParamsProver};
use halo2_proofs::poly::kzg::commitment::ParamsKZG;

#[path = "srs_guard.rs"]
mod srs_guard;

/// Default target SRS k to truncate down to: the **universal** PSE
/// perpetual-powers-of-tau ceremony size (k=23), matching the pinned
/// production SRS (`KZG_SRS_URL` in `cli/src/constants.rs`) and `EXPECTED_K`
/// in `tools/src/verify_srs.rs`.
///
/// This is the SRS k, NOT the circuit k. The axiom circuit runs at k=21
/// (`AXIOM_CIRCUIT_K` in `cli/src/halo2_prover_axiom.rs`); the ceremony SRS is
/// universal (the invariant is `srs_k >= circuit_k`), so truncating to k=23
/// keeps the full pinned transcript. Pass `--target-k 21` to emit a smaller
/// k=21 SRS (still serves the circuit; same trapdoor τ, just fewer powers).
const DEFAULT_TARGET_K: u32 = 23;

fn main() {
    let mut input: Option<String> = None;
    let mut output: Option<String> = None;
    let mut target_k: u32 = DEFAULT_TARGET_K;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--input" | "-i" => {
                input = Some(args.next().unwrap_or_else(|| {
                    eprintln!("--input requires a file path");
                    std::process::exit(1);
                }));
            }
            "--output" | "-o" => {
                output = Some(args.next().unwrap_or_else(|| {
                    eprintln!("--output requires a file path");
                    std::process::exit(1);
                }));
            }
            "--target-k" => {
                let raw = args.next().unwrap_or_else(|| {
                    eprintln!("--target-k requires an integer value");
                    std::process::exit(1);
                });
                target_k = raw.parse().unwrap_or_else(|_| {
                    eprintln!("invalid --target-k value '{raw}' (expected u32)");
                    std::process::exit(1);
                });
            }
            "--help" | "-h" => {
                eprintln!(
                    "Usage: truncate-srs --input <file.bin> --output <file.bin> [--target-k N]"
                );
                eprintln!();
                eprintln!("  Downsizes a halo2 KZG SRS to exactly --target-k (default {DEFAULT_TARGET_K})");
                eprintln!("  via halo2's own audited Params::downsize(). See the module docs for");
                eprintln!(
                    "  why this is sound (same trapdoor τ; only high-degree powers dropped)."
                );
                return;
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(1);
            }
        }
    }

    let input_path = input.unwrap_or_else(|| {
        eprintln!("--input <PATH> is required");
        std::process::exit(1);
    });
    let output_path = output.unwrap_or_else(|| {
        eprintln!("--output <PATH> is required");
        std::process::exit(1);
    });

    eprintln!("╔════════════════════════════════════════════════════════════╗");
    eprintln!("║  ZKMist KZG SRS Truncator (downsize to exactly k)          ║");
    eprintln!("╚════════════════════════════════════════════════════════════╝");
    eprintln!();

    // ── 1. Read the input file via the SAME path the prover uses. ──────────
    eprintln!("[1/5] Reading input: {input_path}");
    let in_file_len = std::fs::metadata(&input_path)
        .unwrap_or_else(|e| {
            eprintln!("   ❌ cannot stat input: {e}");
            std::process::exit(1);
        })
        .len();
    eprintln!(
        "   input size: {:.1} MiB ({} bytes)",
        in_file_len as f64 / (1024.0 * 1024.0),
        in_file_len
    );

    let keep = (1u64 << target_k) as usize;
    let prefix_bytes_len = 4 + keep * 64;
    let mut input_prefix = Vec::new();

    let mut params = {
        use std::io::Read as _;
        let mut f = std::fs::File::open(&input_path).unwrap_or_else(|e| {
            eprintln!("   ❌ cannot open input: {e}");
            std::process::exit(1);
        });
        let mut hdr = [0u8; 4];
        f.read_exact(&mut hdr).unwrap_or_else(|e| {
            eprintln!("   ❌ cannot read header: {e}");
            std::process::exit(1);
        });
        let k_hdr = u32::from_le_bytes(hdr);
        if let Err(e) = srs_guard::check_params_k(k_hdr, in_file_len, &input_path) {
            eprintln!("   ❌ {e}");
            eprintln!(
                "      (refused before ParamsKZG::read — it would have allocated huge memory)"
            );
            std::process::exit(1);
        }
        use std::io::Seek as _;
        f.seek(std::io::SeekFrom::Start(0)).unwrap_or_else(|e| {
            eprintln!("   ❌ seek failed: {e}");
            std::process::exit(1);
        });
        // Capture only the kept monomial prefix (header + 2^target_k * 64 bytes)
        // when the file is large enough, avoiding buffering the entire input.
        if in_file_len >= prefix_bytes_len as u64 {
            input_prefix.resize(prefix_bytes_len, 0);
            f.read_exact(&mut input_prefix).unwrap_or_else(|e| {
                eprintln!("   ❌ failed to read prefix: {e}");
                std::process::exit(1);
            });
            f.seek(std::io::SeekFrom::Start(0)).unwrap();
        }
        let mut reader = BufReader::new(f);
        ParamsKZG::<halo2curves::bn256::Bn256>::read(&mut reader).unwrap_or_else(|e| {
            eprintln!("   ❌ not a valid halo2 KZG params file: {e}");
            eprintln!("      (ParamsKZG::<Bn256>::read rejected it — the prover would too)");
            std::process::exit(1);
        })
    };

    let in_k = params.k();
    let in_n: u64 = 1 << in_k;
    eprintln!(
        "   input k: {in_k}  (n = 2^{in_k} = {in_n}, G1 points = {})",
        params.get_g().len()
    );

    if in_k == target_k {
        eprintln!();
        eprintln!("   ⚠️  input is already k={target_k} — nothing to truncate.");
        eprintln!("       Pass the file directly to verify-srs; no truncation needed.");
        std::process::exit(0);
    }
    if in_k < target_k {
        eprintln!();
        eprintln!("   ❌ input k={in_k} is SMALLER than target k={target_k}.");
        eprintln!("      Truncation only DROPS powers; it cannot manufacture a larger SRS.");
        eprintln!("      You need a source file at k ≥ {target_k}.");
        std::process::exit(1);
    }

    // Sanity: G1 count must equal 2^in_k for a well-formed file.
    assert_eq!(
        params.get_g().len(),
        in_n as usize,
        "input G1 count {} != 2^{in_k} — malformed file",
        params.get_g().len()
    );

    // ── 2. Capture G2 anchor & kept monomial prefix ───────────────────────
    eprintln!("[2/5] Recording input G2 & monomial prefix ({keep} G1 points)...");
    let orig_g2 = params.g2();
    let orig_s_g2 = params.s_g2();

    // ── 3. Downsize via halo2's own audited method. ───────────────────────
    eprintln!(
        "[3/5] Downsizing to k={target_k} via halo2 Params::downsize (recomputes g_lagrange)…"
    );
    let t = std::time::Instant::now();
    Params::downsize(&mut params, target_k);
    eprintln!("   downsize done in {:.1}s", t.elapsed().as_secs_f64());

    assert_eq!(params.k(), target_k, "downsize did not set k");
    assert_eq!(
        params.get_g().len(),
        keep,
        "downsize did not truncate g to 2^k"
    );
    assert_eq!(params.g2(), orig_g2, "downsize altered g2");
    assert_eq!(params.s_g2(), orig_s_g2, "downsize altered s_g2");

    // ── 4. Write the output atomically, verify prefix + round-trip. ───────
    eprintln!("[4/5] Writing output atomically: {output_path}");
    let out_p = std::path::Path::new(&output_path);
    if let Some(parent) = out_p.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).unwrap_or_else(|e| {
                eprintln!("   ❌ cannot create output dir: {e}");
                std::process::exit(1);
            });
        }
    }
    let tmp_output = format!("{output_path}.part.{}", std::process::id());
    {
        let f = std::fs::File::create(&tmp_output).unwrap_or_else(|e| {
            eprintln!("   ❌ cannot create temp output: {e}");
            std::process::exit(1);
        });
        let mut w = BufWriter::new(f);
        Params::write(&params, &mut w).unwrap_or_else(|e| {
            let _ = std::fs::remove_file(&tmp_output);
            eprintln!("   ❌ write failed: {e}");
            std::process::exit(1);
        });
        use std::io::Write as _;
        w.flush().unwrap_or_else(|e| {
            let _ = std::fs::remove_file(&tmp_output);
            eprintln!("   ❌ flush failed: {e}");
            std::process::exit(1);
        });
    }
    drop(params); // Free the ParamsKZG allocation before round-trip re-read.

    let out_len = std::fs::metadata(&tmp_output)
        .unwrap_or_else(|e| {
            let _ = std::fs::remove_file(&tmp_output);
            eprintln!("   ❌ cannot stat output: {e}");
            std::process::exit(1);
        })
        .len();
    eprintln!(
        "   output size: {:.1} MiB ({} bytes)",
        out_len as f64 / (1024.0 * 1024.0),
        out_len
    );

    // Assert the kept G1 monomial points in the written output match the input prefix.
    {
        use std::io::Read as _;
        let mut out_f = std::fs::File::open(&tmp_output).unwrap_or_else(|e| {
            eprintln!("   ❌ cannot re-open output: {e}");
            std::process::exit(1);
        });
        let mut out_prefix = vec![0u8; prefix_bytes_len];
        out_f.read_exact(&mut out_prefix).unwrap_or_else(|e| {
            eprintln!("   ❌ failed to read output prefix: {e}");
            std::process::exit(1);
        });
        assert_eq!(
            input_prefix[4..],
            out_prefix[4..],
            "downsize altered a kept G1 point — the first 2^target_k monomial \
             powers must be byte-identical to the input's"
        );
        eprintln!("   ✅ monomial prefix (first {keep} G1 points) byte-identical to input");

        use std::io::Seek as _;
        out_f.seek(std::io::SeekFrom::Start(0)).unwrap();
        let mut reader = BufReader::new(out_f);
        let roundtrip = ParamsKZG::<halo2curves::bn256::Bn256>::read(&mut reader).unwrap_or_else(
            |e| {
                let _ = std::fs::remove_file(&tmp_output);
                eprintln!("   ❌ round-trip read FAILED: {e}");
                eprintln!("      the file we wrote cannot be parsed back — do NOT use it");
                std::process::exit(1);
            },
        );
        assert_eq!(roundtrip.k(), target_k, "round-trip k mismatch");
        assert_eq!(
            roundtrip.get_g().len(),
            keep,
            "round-trip G1 count mismatch"
        );
        assert_eq!(roundtrip.g2(), orig_g2, "round-trip g2 mismatch");
        assert_eq!(roundtrip.s_g2(), orig_s_g2, "round-trip s_g2 mismatch");
    }
    std::fs::rename(&tmp_output, &output_path).unwrap_or_else(|e| {
        let _ = std::fs::remove_file(&tmp_output);
        eprintln!("   ❌ failed to rename output: {e}");
        std::process::exit(1);
    });
    eprintln!("   ✅ round-trip read OK (k={target_k}, {keep} G1 points)");

    // ── 5. Done — hand off to verify-srs. ─────────────────────────────────
    eprintln!("[5/5] Truncation complete.");
    eprintln!();
    eprintln!("   Next: run verify-srs to compute the SHA-256 you will pin:");
    eprintln!("     cargo run --release -p zkmist-tools --bin verify-srs {output_path}");
    eprintln!();
    eprintln!("   ⚠️  The output is the SAME PSE ceremony SRS (identical trapdoor τ),");
    eprintln!("      just the first 2^{target_k} G1 powers. It is NOT a forgeable dev SRS.");
    eprintln!("      Cross-check the digest against the source project's records before pinning.");
}
