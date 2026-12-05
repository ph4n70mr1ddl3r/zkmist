# Measured Benchmarks — single source of truth

> **This file is the canonical home for every performance/cost number quoted in
> the docs** (README.md, CLAIMING_GUIDE.md, contracts/README.md,
> cli/src/constants.rs). When a number changes, update it HERE first, then
> propagate. Do not quote unmeasured figures elsewhere.

Measured **2026-12-05**, release build, on:

| | |
|---|---|
| CPU | AMD Ryzen 9 5950X (16 cores / 32 threads) |
| RAM | 32 GiB (27 GiB usable) |
| Software | Rust stable (release profile), Foundry, revm via `claim_evm_roundtrip` |
| Circuit | axiom Halo2-KZG claim circuit, **k=21** advice (`~1.69M` cells), TREE_DEPTH=26 (`k=23` production Plonk domain in deployed verifier) |

## Claim transaction (the number users pay)

| Metric | Measured | How |
|---|---|---|
| **Verifier only (`Halo2Verifier.verifyProof`)** | **304,591** | real `Halo2Verifier.axiom.sol` (SHPLONK, BN254 ecPairing precompile) called via revm in `claim_evm_roundtrip` |
| **Claim execution (`ZKMAirdrop.claim()`)** | **360,653** | `ZKMAirdrop.claim()` execution gas in Foundry (`~404k` total tx gas including 21k base + 1,376-byte calldata) |
| Proof size | 1,376 bytes | same run; matches `PROOF_LENGTH_EXPECTED` in `cli/src/constants.rs` |
| USD cost | ~cents at typical Base gas prices (e.g. ~404k tx gas × 0.1 gwei × $3k/ETH ≈ **$0.12**) | estimate — depends on Base gas price; budget ~$1 of ETH to be safe |

> Historical note: earlier docs quoted 350–400K / 510K / ~600K gas for the
> retired PSE circuit, or quoted `304,591` (verifier-only revm gas) as the
> full transaction cost. Actual `ZKMAirdrop.claim()` execution is **360,653** gas
> (**~404k** total tx gas on-chain).

## Contract deployment (Base fork simulation, real verifier bytecode)

`forge script script/Deploy.s.sol` on an `anvil --fork-url https://mainnet.base.org` fork:

| Contract | Gas |
|---|---|
| Halo2Verifier (auto-generated, VK embedded) | 2,293,964 |
| ZKMToken | 1,143,836 |
| ZKMAirdrop | 1,104,249 |
| **Total** | **4,542,049** |

(The earlier "~2.1M full deploy" figure predates the real axiom verifier and is
retired. `contracts/.gas-snapshot` numbers include per-test setup/deploy
overhead and are not directly comparable.)

## Proving requirements (what a claimant's machine needs)

| Metric | Measured | How |
|---|---|---|
| Peak RAM, dev-SRS `k=21` round-trip | **5.5 GiB** | `/usr/bin/time -v` on `test_claim_circuit_evm_roundtrip` under `ZKMIST_DEV_SRS` (`k=21`) |
| Wall time, dev-SRS `k=21` round-trip | **34 s** | same `k=21` dev-SRS run |
| Peak RAM, mainnet `k=23` domain (`zkmist prove`) | **~20+ GiB** | mainnet proves against the universal `k=23` PSE ceremony SRS without downsizing so proofs match the `k=23` Plonk domain of deployed `Halo2Verifier.axiom.sol` |
| Merkle tree build (first `prove`/`fetch`) | ~5–10 min on a modern multicore box, ~4–6 GB RAM (documented estimate from the CLI's streaming builder) | streaming 2^26-leaf Poseidon build, rayon-parallel |

**Practical claimant floor: ~24–32 GB free RAM and ~6 GB disk** (~2.8 GB eligibility
list + ~1.00 GiB `v2_axiom_srs.bin` KZG SRS cache + working space) for
mainnet proving against the deployed `k=23`-domain verifier. (`5.5 GiB` / `~8 GB`
applies only to `ZKMIST_DEV_SRS=1` at `k=21`.)

## Eligibility list distribution

| Metric | Measured |
|---|---|
| GitHub release `v1.0.0-eligibility` | 66 assets, **2.76 GB** total, 65 CSV shards + `manifest.json` |
| Qualified addresses | 64,116,228 (manifest `totalQualified`) |

## On-chain state sanity (2026-12-05)

- `ZKMAirdrop` at `0x4c750652…Ae14a`: root/deadline/cap/verifier/token all match
  the repo constants (verified via direct `eth_call` against `https://mainnet.base.org`).
- See [DEPLOYMENT_RECORD.md](../DEPLOYMENT_RECORD.md) for addresses + tx hashes.
