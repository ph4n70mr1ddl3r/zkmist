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
| Circuit | axiom Halo2-KZG claim circuit, **k=21**, TREE_DEPTH=26 |

## Claim transaction (the number users pay)

| Metric | Measured | How |
|---|---|---|
| **Claim verification gas** | **304,591** | real `Halo2Verifier.axiom.sol` (SHPLONK, BN254 ecPairing precompile) executing `ZKMAirdrop.claim`'s verifier call in revm: `ZKMIST_RUN_CLAIM_ROUNDTRIP=1 cargo test --release -p zkmist-circuits --test claim_evm_roundtrip -- --nocapture` → `gas = 304591`. SRS-independent (the VK/pairing check dominates; dev vs pinned SRS does not change on-chain gas). |
| Proof size | 1,376 bytes | same run; matches `PROOF_LENGTH_EXPECTED` in `cli/src/constants.rs` |
| USD cost | ~cents at typical Base gas prices (e.g. 304,591 gas × 0.1 gwei × $3k/ETH ≈ **$0.09**) | estimate — depends on Base gas price; budget ~$1 of ETH to be safe |

> Historical note: earlier docs quoted 350–400K / 510K / ~600K gas. Those were
> pre-axiom estimates (PSE-era circuit) and are **wrong for the deployed k=21
> axiom verifier**. Use 304,591 (or re-measure and update this file).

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
| Peak RAM, full real-KZG round-trip | **5.5 GiB** | `/usr/bin/time -v` on `test_claim_circuit_evm_roundtrip` (includes dev-SRS generation, keygen, proving, Solidity-verifier codegen, revm verify) |
| Wall time, same full round-trip | **34 s** | same run |
| Proof generation alone (`zkmist prove`) | ~10–40 s | dominated by keygen + `create_proof`; scales with cores |
| Merkle tree build (first `prove`/`fetch --no-verify=false`) | ~5–10 min on a modern multicore box, ~4–6 GB RAM (documented estimate from the CLI's streaming builder) | streaming 2^26-leaf Poseidon build, rayon-parallel |

**Practical claimant floor: ~8 GB free RAM and ~6 GB disk** (2.76 GB eligibility
list + KZG SRS cache + working space). The historical "32 GiB required"
figure referred to the retired PSE k=23 circuit and no longer applies.

## Eligibility list distribution

| Metric | Measured |
|---|---|
| GitHub release `v1.0.0-eligibility` | 66 assets, **2.76 GB** total, 65 CSV shards + `manifest.json` |
| Qualified addresses | 64,116,228 (manifest `totalQualified`) |

## On-chain state sanity (2026-12-05)

- `ZKMAirdrop` at `0x4c750652…Ae14a`: root/deadline/cap/verifier/token all match
  the repo constants (verified via direct `eth_call` against `https://mainnet.base.org`).
- See [DEPLOYMENT_RECORD.md](../DEPLOYMENT_RECORD.md) for addresses + tx hashes.
