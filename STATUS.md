# ZKMist — Live Status

> **Last updated:** 2026-12-05 · canonical deployment record: [DEPLOYMENT_RECORD.md](./DEPLOYMENT_RECORD.md) · measured numbers: [docs/benchmarks.md](./docs/benchmarks.md)

## One-line status

**LIVE on Base mainnet since 2026-07-06 — immutable contracts, claims open until 2027-01-01. The ZK circuit has NOT been externally audited.**

## What is deployed and live

| | |
|---|---|
| Chain | Base (8453) |
| ZKMAirdrop | [`0x4c750652C84Ce52215c093Bd693f63DefDbAe14a`](https://basescan.org/address/0x4c750652c84ce52215c093bd693f63defdbae14a) |
| ZKMToken | [`0xdd602129a871558d83c2517dc0e891db8f7efe0e`](https://basescan.org/address/0xdd602129a871558d83c2517dc0e891db8f7efe0e) |
| Halo2Verifier | [`0x748a45244865a393f8b6300a3d1c7c15fb7b786c`](https://basescan.org/address/0x748a45244865a393f8b6300a3d1c7c15fb7b786c) |
| Merkle root | `0x00cf0fa589ba3f949eec2774dca17df0c00a99497b31d70b76767d4dba38c0ba` |
| Contracts | Fully immutable — no owner, no admin, no pause, no upgrade path |
| Claim window | Open until **2027-01-01 00:00:00 UTC** (10,000 ZKM per claim, max 1,000,000 claims) |
| Announcement | [BitcoinTalk \[ANN\] thread](https://bitcointalk.org/index.php?topic=5602128) |

Live claim/supply counters: run `zkmist status`, or query `totalClaims()` / `totalSupply()` on-chain.

## Soundness posture — read before relying on this for value

- The axiom Halo2-KZG circuit (`k=21` advice columns; deployed `Halo2Verifier.axiom.sol`
  on the `k=23` Plonk domain matching `params-k23.bin`) has **passed the project's
  own test gates** (happy path + negative forgery cases at production depth, real-KZG
  round-trip, on-chain verifier round-trip) but has **NOT had an independent external
  audit** (DEPLOYMENT.md Phase 1).
- The KZG SRS is the public PSE perpetual-powers-of-tau ceremony file
  (k=23, provenance byte-confirmed against the beaconed transcript); the on-chain
  verifier is byte-pinned by the readiness checker (`[1f/8]`).
- A Base Sepolia testnet deployment was **skipped**; mainnet was the first network
  this system was deployed to. This was a documented deviation from the original
  runbook order. Mitigations in place instead: the real-proof → on-chain round-trip
  is exercised by `RUN_REAL_ROUNDTRIP=1 forge test` and by every claim the contract
  has ever accepted.

## What remains open

| Item | Status |
|---|---|
| External audit of the custom circuit surface (Phase 1) | **Open — the only soundness blocker left** |
| Post-deployment monitoring (Phase 7) | Open — run `cargo run -p zkmist-tools --features monitoring --bin monitor -- 0x4c750652C84Ce52215c093Bd693f63DefDbAe14a` |
| Opt-in on-chain round-trip as a standing CI gate | Open — fixture is gitignored by design; regenerate + run before any trust-critical change |

## How the docs are organized

- **Claimants:** [CLAIMING_GUIDE.md](./CLAIMING_GUIDE.md)
- **Architecture / how it works:** [README.md](./README.md), [V2_PLAN.md](./V2_PLAN.md) (historical), [docs/](./docs)
- **Deployment history:** [DEPLOYMENT_RECORD.md](./DEPLOYMENT_RECORD.md)
- **Runbook for any future redeploy:** [DEPLOYMENT.md](./DEPLOYMENT.md)
- **Threat model + disclosure:** [SECURITY.md](./SECURITY.md)
- **Measured numbers (gas/RAM/time):** [docs/benchmarks.md](./docs/benchmarks.md)
