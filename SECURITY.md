# Security Policy

> **Status (2026-12-05): LIVE on Base mainnet since 2026-07-06 — claims are
> being accepted. The ZK circuit has NOT been externally audited.** The
> sections below that discuss the RETIRED PSE-era hand-rolled `secp256k1.rs`
> circuit are preserved as historical record (marked "Historical"). The
> production circuit is `circuits/src/secp_axiom.rs` on **halo2-ecc's audited
> chips** at **k=21**; the remaining unaudited surface is the pubkey
> byte-bridge, the Keccak chip, the Poseidon/Merkle gadgets, and the
> three-pillar wiring. Deployment history:
> [DEPLOYMENT_RECORD.md](./DEPLOYMENT_RECORD.md); live state:
> [STATUS.md](./STATUS.md).

## Reporting a Vulnerability

**Do not report security vulnerabilities through public GitHub issues.**

If you discover a security vulnerability in ZKMist, please disclose it responsibly:

1. **Open a private security advisory** on GitHub: go to the repository → Security → "Report a vulnerability"
2. **Or contact the maintainers directly** via the contact methods listed in the repository

Please include the following in your report:

- Description of the vulnerability
- Steps to reproduce (if applicable)
- Potential impact (e.g., proof forgery, double-claim, supply inflation)
- Affected component (circuits, CLI, contracts, merkle-tree)

## Response Timeline

- **Acknowledgment**: within 48 hours
- **Initial assessment**: within 7 days
- **Resolution**: depends on severity and complexity

## Responsible Disclosure

We ask that you:

- Do not exploit the vulnerability beyond what is necessary to demonstrate it
- Do not access or modify other users' data
- Give us reasonable time to respond before any public disclosure

## Known Security Considerations

### Smart Contracts
- All contracts are **immutable** (no admin, no owner, no upgrade mechanism)
- The `Halo2Verifier` uses real KZG pairing verification via BN254 ecPairing precompile
- The VK is embedded inline in `Halo2Verifier.axiom.sol` (no separate verifying-key contract); it must match the production circuit
- Double-claim prevention relies on the nullifier uniqueness of `poseidon(key, domain)`

### ZK Circuits
- The secp256k1 scalar multiplication runs on **halo2-ecc chips**
  (`secp_axiom.rs`); the custom surface is the pubkey **byte-bridge**,
  the Keccak-256 chip, the Poseidon/Merkle gadgets, and the three-pillar wiring.
- Advice columns are shaped for **k=21** (~1.69M cells) while the pinned PSE
  ceremony SRS and deployed `Halo2Verifier.axiom.sol` Plonk domain run at **k=23**.

### CLI & Protocol Hardening
- Private keys are read from hidden input (`rpassword`) or files checked for safe
  permissions (`--key-file`), zeroized on drop (`zeroize::Zeroizing`). Passing
  `--private-key` on the command line is discouraged because CLI arguments leak
  to shell history and process listings (`ps`).
- Eligibility files are verified per-shard via SHA-256 against `manifest.json`,
  which is checked against the compiled-in `KNOWN_MERKLE_ROOT`. The raw snapshot
  was extracted from public Ethereum L1 BigQuery data (`>= 0.004 ETH` cumulative
  successful transaction fees before `2026-01-01 00:00:00 UTC`).
- Cross-chain replay protection: `ZKMAirdrop.claim()` binds `block.chainid`
  (`8453`) as the 4th verifier public instance `[merkleRoot, nullifier, recipient, chain_id]`.
- Canonical nullifier check: `ZKMAirdrop.claim()` enforces `uint256(nullifier) < f_q`
  (BN254 scalar field order) in addition to `nullifier != 0`, preventing modular
  aliasing above `f_q`.
- Network & timing privacy: Direct RPC queries (`status`, `submit`) and
  relayer HTTP calls expose the caller's IP address to the endpoint operator;
  privacy-sensitive claimants should route submissions through a VPN or Tor.
- Proof files contain nullifiers and recipient addresses (never the qualified L1
  address or private key) and are written atomically with mode `0600`.

## Audit Status

> **⚠️ No external audit has been performed yet — and the contracts are live.**
> An audit of the custom circuit surface (pubkey byte-bridge, Keccak chip,
> Poseidon/Merkle gadgets, three-pillar wiring) was a prerequisite in the
> original runbook; the mainnet deployment (2026-07-06) preceded it as a
> documented deviation. It remains the only open soundness item — see
> [STATUS.md](./STATUS.md).

## Pre-Deployment Checklist

> Kept as the historical gate record for the 2026-07-06 mainnet deployment.
> For any FUTURE deployment, re-run every step below.

Before mainnet deployment, ALL of the following must be completed:

### Critical (blocked deployment in the original runbook)
- [x] **Circuit soundness suite green** — under the axiom backend this is
  `cargo test --release -p zkmist-circuits`: honest happy-path, the four
  negative forgery cases (`test_axiom_claim_rejects_wrong_root` /
  `_wrong_nullifier` / `_zero_recipient` / `_key_above_n`), production depth-26
  at k=21, and the real-KZG round-trip — all green. (The PSE-era k=23
  MockProver confirmations of 2026-06-29 — `test_secp256k1_mock_prover`,
  `test_circuit_merkle_nullifier_e2e` — were superseded when those hand-rolled
  gadgets were replaced by the axiom stack.)
- [ ] **External security audit** of the custom circuit surface (pubkey
  byte-bridge, Keccak chip, Poseidon/Merkle gadgets, three-pillar wiring) —
  **STILL OPEN; mainnet deployed without it (documented deviation)**
- [x] **Generate the on-chain verifier** from the real circuit VK. **✅ Done (axiom backend, k=21 advice / k=23 Plonk domain):** `Halo2Verifier.axiom.sol` is the snark-verifier-generated verifier with the VK embedded inline (571 non-zero `mstore` constants; no separate `Halo2VerifyingKey.sol`). Emitted by `circuits/tests/claim_evm_roundtrip.rs` under `ZKMIST_RUN_CLAIM_ROUNDTRIP=1` + `ZKMIST_EMIT_VERIFIER` + `ZKMIST_USE_PINNED_SRS=1` against the pinned PSE ceremony SRS:
  ```
  ZKMIST_RUN_CLAIM_ROUNDTRIP=1 \
  ZKMIST_EMIT_VERIFIER=contracts/src/Halo2Verifier.axiom.sol \
  ZKMIST_USE_PINNED_SRS=1 \
  cargo test --release -p zkmist-circuits test_claim_circuit_evm_roundtrip -- --nocapture
  ```
  See [DEPLOYMENT.md](./DEPLOYMENT.md) Phase 3. The readiness checker confirms `AXIOM_CIRCUIT_K=21`, pairing gate presence, and verifier SHA-256 pinning; the real-KZG → on-chain round-trip (`RUN_REAL_ROUNDTRIP=1 forge test --match-contract RealRoundtrip`) verifies honest and negative rejection cases.
- [x] **Verify VK matches the circuit** — the readiness checker confirms prover `AXIOM_CIRCUIT_K=21` and pinned verifier artifact; the on-chain round-trip is the end-to-end k/VK consistency gate.
- [–] **Testnet deployment** — **SKIPPED (documented deviation):** mainnet was deployed first, on 2026-07-06, without a Base Sepolia rehearsal. See [DEPLOYMENT.md](./DEPLOYMENT.md) Phase 5 and [STATUS.md](./STATUS.md).
- [x] **Real claims on mainnet** — the live contract has accepted real claims (the strongest available E2E: real prover, real gas, immutable verifier). `scripts/e2e-test.sh` remains available for local regression testing.

### High Priority
- [x] **Regenerate gas snapshot**: `cd contracts && forge snapshot` (77 default tests; snapshot committed)
- [x] **Add mint validation** to ZKMToken: reject zero address and zero amount ✅
- [x] **Add deadline rejection test**: verify claims rejected after 2027-01-01 ✅
- [x] **Add deployer balance check**: deploy script verifies sufficient ETH ✅
- [x] **Add verifier & malleability negative tests**: Foundry suite (`ZKM.verify.t.sol`, `Malleability.t.sol`, `ZKM.realroundtrip.t.sol`) rejects wrong recipient, wrong nullifier (`0`, `>= f_q`, mismatched), wrong chain ID, and tampered proofs ✅
- [x] **Update `AIRDROP_CONTRACT`** in `cli/src/constants.rs` after deployment ✅
- [x] **Generate real proof + verify on mainnet end-to-end** ✅ (live claims since 2026-07-06)
- [x] **Proof size validation**: ✅ measured **1376 bytes** (SHPLONK) against the
  client bounds `[500, 4000]` (`PROOF_LENGTH_MIN`/`MAX`) and expected
  `PROOF_LENGTH_EXPECTED = 1376` in `cli/src/constants.rs`. (The pre-axiom
  "~5888 bytes / [4000, 8000]" estimate was stale and would have rejected every
  valid proof; the bounds were corrected with the axiom migration.)
- [x] **Run the readiness checker**: `cargo run -p zkmist-tools --bin readiness` —
  the verifier byte-pin `[1f/8]` and constants checks are green. (Housekeeping
  gates — clippy/fmt — are tracked separately from soundness.)
- [ ] **Set up on-chain monitor** (Phase 7 — open): `cargo run -p zkmist-tools --features monitoring --bin monitor -- <airdrop_address>`

### Recommended
- [x] Integration test: generate real Halo2 proof → submit to a chain — ✅ superseded by real mainnet claims + the opt-in Forge round-trip (`RUN_REAL_ROUNDTRIP=1`)
- [x] Cross-check circuit vectors & edge cases ✅ property/edge-case tests across `circuits/`, `cli/`, `merkle-tree/`, and `contracts/test/ZKM.fuzz.t.sol`
- [x] Benchmark proving time + memory ✅ [docs/benchmarks.md](./docs/benchmarks.md) (`34 s` / `5.5 GiB` under `k=21` dev SRS on 16-core desktop; mainnet `k=23` domain uses `~20+ GiB` RAM)
- [ ] Set up monitoring/alerting for the deployed contracts (Phase 7 — open)
  - Run: `cargo run -p zkmist-tools --features monitoring --bin monitor -- <address> --rpc https://mainnet.base.org`
- [x] Replace the hand-rolled secp256k1 with an audited library ✅ done via the axiom migration (`halo2-ecc` chips in `secp_axiom.rs`); the remaining custom glue is the external-audit scope above
- [x] Replace the hand-rolled Poseidon with a vetted implementation ✅ done (`halo2-base` Poseidon; permutation params cross-checked against `light-poseidon` in `tests/poseidon_axiom.rs`)
- [ ] External review of the hand-ported Keccak gadget (`keccak_axiom.rs`) — in audit scope

## Soundness Hardening (Applied)

> **HISTORICAL — PSE era.** This section describes the retired hand-rolled
> `secp256k1.rs` gadget that was replaced by `secp_axiom.rs` on halo2-ecc's
> audited chips (see `docs/axiom-backend-migration.md`). It is preserved
> because the findings motivated the migration; it does **not** describe the
> current circuit. Current remaining audit scope: the pubkey byte-bridge, the
> Keccak chip, the Poseidon/Merkle gadgets, and the three-pillar wiring.

The following hardening measures have been applied to the secp256k1 non-native
field arithmetic gadget:

1. **Raw limb carry chain in `field_add_carried`**: The carry chain now uses
   RAW limb sums (not mod-p reduced values) for the carry-propagated addition
   gate. This correctly constrains: `a[i] + b[i] + carry_in = raw_result[i] + carry_out * 2^64`.
   The mod-p reduced result is assigned separately and verified by terminal checks.

2. **Removed incorrect `field_mul` reduction cross-check**: The previous constraint
   `wide[0] + c*wide[4] == result[0]` was mathematically wrong (doesn't account for
   carry propagation during reduction). Removed; soundness comes from
   `check_on_curve` and `constrain_affine`.

3. **Fixed `conditional_select` double-assignment**: The selector validation row
   previously assigned different values to the same advice cell, causing copy
   constraint violations. Fixed with single-assignment pattern.

4. **Fixed limb range check byte ordering**: The running-sum range check now
   processes bytes MSB-first (big-endian) so `z[8]` correctly equals the limb value.

5. **Consistent carry propagation in `field_sub`**: Uses `field_add_carried`
   for the final addition step, ensuring subtraction also propagates carries.

6. **`field_mul` / `field_add_carried` / `field_sub` mod-p reduction —
   IMPLEMENTED via sound integer carry chains (2026 rewrite).** The earlier
   Schwartz–Zippel product check was **mathematically incorrect** for the
   base-2^64 limb representation (limb polynomials evaluated at r=65537 do
   not match integer arithmetic in base 2^64, so it failed for honest
   provers) and was **removed** (the dead `verify_product` helper remains in
   `secp256k1.rs`). It was replaced with the strategy used by audited
   non-native libraries (`halo2wrong`, `scroll-tech/halo2-secp256k1`): a
   range-checked integer carry chain (`carry_chain_columns`) that proves
   `Σ wide[k]·2^(64·k) ≡ result` over the integers with the final carry-out
   constrained to 0, plus a witnessed quotient `q` with `result + q·p = V`
   and a canonicalization proof `result < p` (`reduce_canonical_mod_p`).
   Because every operand is ≪ p_BN254, the `s_add`/`s_mul`/`s_add_carry`
   gates are exact INTEGER identities — there is no modular wraparound to
   hide behind. See `circuits/src/secp256k1.rs`.
   **Validation status:** implementation complete; `configure()` digest
   matches `EXPECTED_CS_DIGEST` (`f8f4b46128dd613f`); the k=23 MockProver
   confirmation run (the `#[ignore]d` tests) is the remaining pre-deployment
   gate — see the checklist and the code comment in `secp256k1.rs`.

## Known Issues (Blocking Mainnet) — HISTORICAL, all resolved

> **HISTORICAL — PSE era.** Every issue in this section was resolved by the
> axiom backend migration (audited `halo2-ecc`/`halo2-base` chips at k=21).
> The currently-open item is the external audit — see [STATUS.md](./STATUS.md).

**`field_mul` / `field_add_carried` / `field_sub` reductions — IMPLEMENTED via sound carry chains (2026 rewrite); ✅ MockProver-CONFIRMED at k=23 (2026-06-29 run).** The wide→narrow reduction in `field_mul`, the raw→reduced step in `field_add_carried`, and `neg_b` in `field_sub` use explicit range-checked integer carry chains plus a witnessed quotient `q` with `result + q·p = V` and a canonicalization proof `result < p` (see `carry_chain_columns` / `reduce_canonical_mod_p` / the rewritten `field_sub` in `secp256k1.rs`). The `configure()` digest matches `EXPECTED_CS_DIGEST` (`f8f4b46128dd613f`), so the gate/column structure is sound.

✅ **Confirmed by the 2026-06-29 MockProver run at k=23:** `test_secp256k1_mock_prover` (36s, 14.8 GiB peak RSS, release) verifies the full scalar multiplication, `check_on_curve`, `constrain_affine` (k·G == pubkey), and limb range checks, and derives the test-vector address `0xfcad0b19bb29d4674531d6f115237e16afce377c`.

⚠️ **What this does and does NOT prove:** MockProver confirms the constraints are (a) satisfiable for an honest witness and (b) reject every tested forgery — i.e. the carry-chain reduction and the three-pillar binding are sound *as constraints*. It does **not** replace an external audit of the secp256k1/Keccak/Poseidon gadgets, and it does **not** exercise the real KZG commitment/transcript path (that requires the pinned SRS + Solidity verifier round-trip — see [DEPLOYMENT.md](./DEPLOYMENT.md) Phases 2–4).

✅ **The full E2E circuit (`test_circuit_merkle_nullifier_e2e`) PASSES `verify()` at k=23 (2026-06-29 confirmation run; 2:49 wall, 19.5 GiB peak RSS, release).** The honest end-to-end proof verifies and the three-pillar binding (secp scalar ↔ Keccak address ↔ nullifier) is sound as constraints. The wiring fixes that made the honest path possible are pinned by native tests: three latent Keccak correctness bugs (see the next item) plus a test-harness Merkle-depth bug. (Same caveat as above: MockProver confirms constraint soundness, not the real-KZG path or an audit.)

**`cond_swap` Merkle gadget — FIXED (2026 review).** The previous version's
`out = term1 + term2` gate left `term1`/`term2` as free advice cells, making
the Merkle membership proof non-binding. It now constrains `sel*b`,
`(1-sel)*a`, `sel*a`, and `(1-sel)*b` with multiplication gates (mirroring
`conditional_select_field`).

**Keccak correctness — FIXED (2026 validation).** The full E2E MockProver
test now passes at k=23. Getting there required fixing **three latent Keccak
bugs** that MockProver could not catch on its own — every per-bit gate
(`s_xor`, `s_andnot`, `s_byte_decomp`) was satisfiable, so the witness was
internally consistent but computed a *wrong* digest. None was caught before
because the isolated Keccak test only checked gate satisfiability and never
compared its constrained output to `tiny_keccak`. All three are now fixed and
pinned by instant native tests plus a constrained `tiny_keccak` cross-check:
  1. **Corrupted `RC` round-constant table** (from index 5): a bogus
     `0x0000000000000080` was inserted, shifting every later constant down by
     one and dropping `RC[23]`. This single constant is shared by the native
     `keccak_f` and the circuit's `iota_step`, so both silently produced a
     wrong digest. Replaced with the canonical XKCP table; pinned by
     `test_keccak_f_matches_tiny_keccak_empty` (validates `keccak_f` against
     `Keccak-256("")` and against a clean 2D reference).
  2. **`rotate_lane` was a RIGHT rotation** (Keccak's ρ and θ-`rot(C,1)` are
     LEFT rotations). ρ is pure cell rearrangement with no gate, so it passed
     MockProver. Now matches `u64::rotate_left`; pinned by
     `test_rotate_lane_is_left_rotation` (all 64 offsets × edge seeds).
  3. **`chi_step` transposed its output**: it looped `for y { for x }` and
     `push`ed, storing lane (x,y) at index `y*5+x` instead of the `x*5+y`
     convention used everywhere else. Per-bit gates stayed satisfied. Now
     stores at `x*5+y`; pinned via the isolated Keccak test's constrained
     `tiny_keccak` cross-check (160 address bits).

The test harness was also fixed: `test_circuit_merkle_nullifier_e2e` now
builds the Merkle proof at the full `TREE_DEPTH` via
`build_single_leaf_proof` (it previously built a depth-4 tree and zero-padded
the upper 22 levels, which could never match the circuit's 26-level root).

With the honest path verified, the four full-circuit negative tests are no
longer blocked (each is `#[ignore]`d, ~2 min at k=23 release) — they confirm forged
Merkle proofs / rotated nullifiers / zero or out-of-range recipients are
rejected.

**`field_add_carried` Phase 1 carry chain — FIXED (2026 follow-up).** The
bottom `carry_in` was previously a witnessed-but-unconstrained zero and the
inter-limb `carry_in` cells were free witnesses (not chained to the previous
`carry_out`). Now chained + zero-constrained, so `raw == a + b` is actually
proven.

The secp256k1 MockProver test previously produced 8 permutation failures in `constrain_affine`.
This was caused by the unconstrained wide-to-narrow reduction in `field_mul`.

**History (so this section stops contradicting itself):**
1. First attempt: a Schwartz–Zippel product check on every `field_mul`.
   **Reverted** — mathematically incorrect for base-2^64 limbs (limb
   polynomials at r=65537 do not match integer arithmetic in base 2^64, so it
   failed for honest provers). The dead `verify_product` helper remains in
   `secp256k1.rs`.
2. Current fix (applied): sound integer carry chains — `carry_chain_columns`
   (range-checked, final carry-out = 0) + `reduce_canonical_mod_p` (witnessed
   quotient `q` with `result + q·p = V` + canonicalization `result < p`).
   Same strategy as audited non-native libraries. `field_mul`,
   `field_add_carried`, and `field_sub` all route through it.

**Status:** IMPLEMENTED and ✅ **MockProver-confirmed at k=23** (2026-06-29 run). The earlier `"⚠️ CORRECTION — currently UNCONSTRAINED / check_on_curve is vacuous / scalar mul is non-binding"` text in this file described the PRE-carry-chain state and is removed; it directly contradicted the implemented code. Confirmation commands (each ~2 min / ~15–20 GiB RSS at k=23 release):
```bash
cargo test --release -p zkmist-circuits test_secp256k1_mock_prover        -- --ignored --nocapture
cargo test --release -p zkmist-circuits test_circuit_merkle_nullifier_e2e -- --ignored --nocapture
```
(MockProver confirms constraint soundness; it does not replace the external audit or the real-KZG/Solidity round-trip.)

**VK (regenerated)**: `Halo2VerifyingKey.sol` is now the real k=23 VK (non-zero fixed +
permutation commitments), emitted by `gen-production-verifier --emit` against
the pinned PSE SRS. The earlier placeholder (k=21 / 2M rows / all-zero fixed
commitments) is retired. (Historical context: the secp256k1 carry-chain
soundness rewrite first pushed k 22→24, then the `point_add_mixed`
optimization halved the witness and brought it back to k=23.) The E2E
MockProver test passes at k=23; the remaining blocker for the VK is the
real-KZG → on-chain round-trip (`test_realKzgRoundtrip` with a real fixture),
not the VK emission itself.

**Remaining recommendation**: Replace the hand-rolled secp256k1 gadget with an audited library
for defense-in-depth:
- `scroll-tech/halo2-secp256k1`
- `privacy-scaling-explorations/halo2wrong`

This remains a **recommended** step (no longer blocking) after the product verification fix.

## Nullifier Collision Analysis (Birthday Bound)

The nullifier is computed as `poseidon(Fr(key), Fr(domain))` where Poseidon
outputs a 254-bit field element (BN254 scalar field).

For 1,000,000 claims (worst case), the probability of at least one nullifier
collision follows the birthday bound:

```
p(collision) ≈ n² / (2q)
             = (10⁶)² / (2 × 2.89 × 10⁷⁶)      # q ≈ 2²⁵⁴ ≈ 2.89 × 10⁷⁶
             = 10¹² / 5.78 × 10⁷⁶
             ≈ 1.7 × 10⁻⁶⁵  (negligible)
```

(An earlier revision of this section wrote "10⁶²/2²⁵⁵ ≈ 10⁻⁷²" — that
arithmetic was wrong; the correct bound is ≈ 1.7 × 10⁻⁶⁵ as derived above.
The conclusion is unchanged.)

For context, winning the Powerball jackpot (~1 in 292 million, ≈ 3.4 × 10⁻⁹)
is roughly **10⁵⁶ times more likely** than a single nullifier collision.

The theoretical birthday bound above alone is overwhelmingly sufficient (nullifier uniqueness tests in the Rust suite provide additional sanity checks).

## Post-Deployment Monitoring

Once the contracts are deployed on Base mainnet, the following should be monitored:

### On-Chain Metrics (query via RPC or BaseScan API)

| Metric | Method | Alert Threshold |
|--------|--------|-----------------|
| Claims per hour | `airdrop.totalClaims()` diff over 1h | > 10,000/h (abnormal surge) |
| Gas price spike during claims | Block base fee | > 10 gwei sustained |
| Duplicate nullifier attempt | Watch reverted `claim()` tx logs for `"Already claimed"` | Any abnormal spike |
| Supply anomaly | `token.totalSupply()` vs `claims × 10,000e18` | `totalSupply() > claims × 10,000e18` (less is normal when holders burn) |

### Simple Monitoring Script (example)

```bash
# Poll every 60 seconds, alert on anomalies
while true; do
  claims=$(cast call $AIRDROP_ADDR "totalClaims()(uint256)" --rpc-url https://mainnet.base.org)
  supply=$(cast call $TOKEN_ADDR "totalSupply()(uint256)" --rpc-url https://mainnet.base.org)
  echo "$(date) claims=$claims supply=$supply"
  sleep 60
done
```

### Recommended Tools
- **BaseScan alerts**: Set up email/webhook for all transactions to the airdrop contract
- **Tenderly** or **OpenZeppelin Defender**: Transaction monitoring + anomaly detection
- **Dune dashboard**: Track cumulative claims, supply, and burn rate over time
- **GitHub Actions scheduled job**: Run weekly CI including the slow `ZKMIST_RUN_CLAIM_ROUNDTRIP=1` `claim_evm_roundtrip` test (`ci.yml` schedule — Sunday 03:00 UTC)
