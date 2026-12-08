# ZKMist (ZKM)

**Fully community-owned, privacy-preserving ERC-20 token on Base.**

[![Chain](https://img.shields.io/badge/chain-Base-0052FF)](https://base.org)

**Announcement:** [BitcoinTalk \[ANN\] thread](https://bitcointalk.org/index.php?topic=5602128)

> **⚠️ LIVE on Base mainnet (since 2026-07-06) — the ZK circuit is NOT externally audited.** The contracts ([DEPLOYMENT_RECORD.md](./DEPLOYMENT_RECORD.md)) are immutable and accepting claims (10,000 ZKM each, until 2027-01-01). The axiom Halo2-KZG circuit shapes advice columns at **k=21** (~1.69M cells) and proves/verifies on the **k=23** Plonk domain matching the deployed `Halo2Verifier.axiom.sol` (honest happy-path + negative forgery cases pass; the real-KZG prover and the on-chain verifier round-trips pass), and the soundness-critical **wiring between the secp256k1 scalar, the Keccak-derived address, and the nullifier is constrained** (leaf↔address, nullifier↔scalar, pubkey↔Keccak-input). However, the custom pubkey byte-bridge / Keccak / Poseidon-Merkle gadgets and the three-pillar wiring **have not been independently audited** — treat claims accordingly. The committed-verifier on-chain round-trip (`contracts/test/ZKM.realroundtrip.t.sol`) is an opt-in gate (`RUN_REAL_ROUNDTRIP=1`) with an uncommitted fixture (while CI's `rust-test-slow` job runs `ZKMIST_RUN_CLAIM_ROUNDTRIP=1 cargo test --release -p zkmist-circuits --test claim_evm_roundtrip`). The KZG SRS is pinned and its provenance is byte-confirmed against the public ceremony transcript (`tools/src/verify_srs_from_ptau.rs`); the on-chain verifier is byte-pinned by the readiness checker. See [STATUS.md](./STATUS.md) for live state, [SECURITY.md](./SECURITY.md), [DEPLOYMENT.md](./DEPLOYMENT.md), and [V2_PLAN.md](./V2_PLAN.md) for architecture.
>
> Note: a high test count is **not** a soundness signal — Halo2's `MockProver` only verifies gates that exist; it cannot detect a *missing* constraint.

ZKMist is an airdrop token where 100% of supply goes to claimants — no team allocation, no treasury, no investors, no pre-mine. Every claimant receives exactly **10,000 ZKM**. Claims are anonymous: the qualified Ethereum address is never linked to the receiving address on-chain.

~64.1 million Ethereum addresses that paid ≥0.004 ETH in cumulative transaction fees on mainnet before 2026 are eligible. Up to **1 million claimants** can claim before **2027-01-01**.

---

## How It Works

```
  GitHub (eligibility list, ~2.8 GB)
       │
       ▼
  Local CLI
  $ zkmist fetch                        # download eligibility list (GitHub Releases)
  $ zkmist prove                        # generate Halo2-KZG ZK proof locally (~10-40 sec)
       │
  ┌────┴────────────┐
  ▼                  ▼
Direct submit    Any Relayer
  │                  │      (permissionless)
  └────────┬─────────┘
           ▼
  ZKMAirdrop (Base) — IMMUTABLE
  • Verify Halo2-KZG proof
  • Check nullifier unused, claim cap, deadline
  • MINT 10,000 ZKM to recipient

  On-chain: ✗ qualified address (HIDDEN)
            ✓ nullifier (opaque) + recipient
            No admin. No owner. No pause.
```

### Privacy Guarantee

The claimant's qualified Ethereum address is **never revealed on-chain**. The proof commits only:
- A **nullifier** — `poseidon(privateKey, domain)` — prevents double-claims without revealing identity
- A **recipient** — any address the claimant chooses

A relayer or observer cannot link the qualified address to the receiving address.

---

## Token Economics

| Parameter | Value |
|-----------|-------|
| **Name** | ZKMist |
| **Symbol** | ZKM |
| **Decimals** | 18 |
| **Max Supply** | 10,000,000,000 ZKM (10 billion) |
| **Initial Supply** | 0 (minted on claim) |
| **Per-Claim Amount** | 10,000 ZKM (fixed) |
| **Max Claims** | 1,000,000 |
| **Claim Deadline** | 2027-01-01 00:00:00 UTC |
| **Chain** | Base (chain ID: 8453) |
| **Burnable** | Yes — holders can burn via `burn()` / `burnFrom()` |

**Unclaimed tokens are never minted.** If only 300K people claim, the total supply is 3B ZKM — forever.

---

## Eligibility

> Any Ethereum mainnet address that paid **≥0.004 ETH** in cumulative gas fees on successful transactions before **2026-01-01 00:00:00 UTC**.

- **Qualified addresses:** 64,116,228 (extracted from Google BigQuery)
- **Scope:** Ethereum L1 mainnet only
- **Threshold:** ~$8–12 at average prices — filters dust/spam, captures virtually all real users

---

## Quick Start

### Prerequisites

- **Rust** (stable) — [rustup.rs](https://rustup.rs)
- **~24–32 GB free RAM** recommended for mainnet proof generation. Because `Halo2Verifier.axiom.sol` was generated against the universal `k=23` PSE KZG SRS (`params-k23.bin`) without downsizing, mainnet keygen/proving runs on the `k=23` Plonk domain (**~20+ GiB RAM**; vs. `~5.5 GiB` under `ZKMIST_DEV_SRS=1` at `k=21` — see [docs/benchmarks.md](./docs/benchmarks.md)). The first `prove`/`fetch` also builds the 2^26 Poseidon tree (~5–10 min multicore, ~4–6 GB RAM).
- **~6 GB disk** (2.8 GB eligibility list + KZG SRS cache + working space)

### Build

```shell
# Clone (with Solidity submodules for contract development)
git clone --recursive https://github.com/ph4n70mr1ddl3r/zkmist.git
cd zkmist

# Build the CLI
cargo build --release -p zkmist-cli
```

### Claim Tokens

```shell
# 0. Check claim window status
zkmist status

# 1. Download the eligibility list (~2.8 GB, verifies SHA-256 + Merkle root)
zkmist fetch

# 2. Check if your address is eligible
zkmist check 0xYourAddress...

# 3. Generate a Halo2-KZG proof locally (interactive — prompts for private key + recipient)
zkmist prove

# 4. Submit the proof to Base (pay gas, or use a relayer)
zkmist submit ~/.zkmist/proofs/zkmist_proof_*.json
```

### Verify a Proof Locally

```shell
zkmist verify ~/.zkmist/proofs/zkmist_proof_*.json
```

Runs the real on-chain `Halo2Verifier` (the exact Base bytecode) inside a local
EVM (revm) via `forge test` — a pass means `submit` will succeed, with no
transaction broadcast. Requires the source tree + Foundry (unlike `prove`/
`submit`, which ship standalone); install Foundry from
<https://book.getfoundry.sh>.

---

## Project Structure

```
zkmist/
├── circuits/          # Halo2-KZG circuit definitions (axiom stack)
│   └── src/
│       ├── lib.rs            # Module map
│       ├── claim_axiom.rs    # Top-level claim circuit (three-pillar wiring)
│       ├── secp_axiom.rs     # secp256k1 pubkey gadget (halo2-ecc) + K<n proof
│       ├── keccak_axiom.rs   # Constrained Keccak-256 chip
│       ├── poseidon_axiom.rs # Poseidon sponge (halo2-base convention)
│       ├── merkle_axiom.rs   # 26-level Merkle path verification
│       └── nullifier_axiom.rs# poseidon(key, domain) nullifier
├── cli/               # User-facing CLI tool (Rust)
│   └── src/
│       ├── main.rs               # fetch, prove, submit, verify, check, status,
│       │                         # bench, gen-roundtrip-fixture
│       ├── halo2_prover_axiom.rs # Real-KZG SHPLONK prover (pinned SRS)
│       ├── constants.rs          # Pinned addresses / roots / SRS hash
│       └── commands.rs
├── merkle-tree/       # Poseidon Merkle tree library (shared)
│   └── src/
│       ├── lib.rs        # Legacy (light-poseidon) API
│       └── halo2base.rs  # Production: halo2-base sponge convention
├── tools/             # Dev utilities
│   └── src/
│       ├── compute_root.rs          # Compute Merkle root from CSV
│       ├── readiness.rs             # Pre/post-deployment readiness checker
│       ├── monitor.rs               # On-chain monitoring tool (feature "monitoring")
│       └── verify_srs_from_ptau.rs  # SRS provenance vs ceremony transcript
├── contracts/         # Solidity (Foundry)
│   ├── src/
│   │   ├── ZKMToken.sol            # ERC-20, mintable by airdrop, burnable
│   │   ├── ZKMAirdrop.sol          # Immutable claim contract
│   │   └── Halo2Verifier.axiom.sol # Auto-generated KZG verifier (byte-pinned)
│   ├── test/          # Unit + e2e + fuzz + integration tests
│   └── script/
│       └── Deploy.s.sol
├── scripts/           # Deployment and testing scripts
│   ├── mainnet-deploy.sh     # Base mainnet deployment (gated)
│   ├── testnet-deploy.sh     # Base Sepolia deployment
│   └── e2e-test.sh           # Full local E2E test suite
├── STATUS.md              # Live status (deployed addresses, open items)
├── DEPLOYMENT_RECORD.md   # Canonical on-chain deployment record
└── V2_PLAN.md             # Architecture document (historical)
```

---

## Smart Contracts

| Contract | Description |
|----------|-------------|
| **ZKMToken** | ERC-20 with 10B max supply. Mintable only by the airdrop contract. Burnable by holders. |
| **ZKMAirdrop** | Immutable claim contract — verifies Halo2-KZG proof, checks nullifier/cap/deadline, mints tokens. |
| **Halo2Verifier** | Auto-generated from circuit VK. KZG pairing verification using BN254 ecPairing precompile. |

### Gas

Measured 2026-12-05 on the real deployed verifier — canonical numbers live in
[docs/benchmarks.md](./docs/benchmarks.md):

| Operation | Gas | Cost (Base) |
|-----------|-----|-------------|
| **Verifier only (`Halo2Verifier.verifyProof`)** | **304,591** | revm local verifier measurement |
| **Claim execution (`ZKMAirdrop.claim()`)** | **360,653** | **~404k** total tx gas incl. intrinsic + calldata (~cents on Base) |
| **Full Deploy (3 contracts)** | **4,542,049** | (verifier 2,293,964 + token 1,143,836 + airdrop 1,104,249) |

> **Note:** axiom Halo2-KZG (SHPLONK) proofs are ~1.4 KB (1376 bytes). The
> verifier performs full BN254 pairing verification via the `ecPairing`
> precompile (address `0x08`); the pairing check dominates claim gas.
> (The older ~600K-claim / ~2.1M-deploy figures were pre-axiom estimates and
> are retired.)

### Test

```shell
cd contracts
forge test -vvv
forge snapshot                     # Gas snapshot
```

---

## ZK Proof Pipeline

### Circuit (`circuits/`)

The Halo2-KZG circuit proves:

1. **Key → Address:** Derives an Ethereum address from the private key via secp256k1 + Keccak-256
2. **Merkle Membership:** Verifies the address is in the eligibility tree (26-level Poseidon)
3. **Nullifier Correctness:** Confirms `poseidon(Fr(key), Fr(domain))` matches the submitted nullifier
4. **Non-zero Recipient:** Rejects `address(0)` to prevent token burns

Public inputs: `[merkleRoot, nullifier, recipient, chain_id]`. No journal — inputs are direct calldata (`proof`, `nullifier`, `recipient`; the contract injects its committed `merkleRoot` and `block.chainid` before calling the verifier).

**Constraint summary:** Secp256k1 scalar multiplication (`sk * G`), public-key coordinate-to-byte decomposition (`secp_axiom.rs`), Keccak-256 address derivation (`keccak_axiom.rs`), 26-level `halo2-base` Poseidon Merkle inclusion (`merkle_axiom.rs`), and Poseidon nullifier binding (`nullifier_axiom.rs`) are wired in [`claim_axiom.rs`](./circuits/src/claim_axiom.rs). See [docs/axiom-backend-migration.md](./docs/axiom-backend-migration.md) for historical migration notes.

### Merkle Tree (`merkle-tree/`)

| Parameter | Value |
|-----------|-------|
| **Depth** | 26 levels (67,108,864 leaves, ~64.1M populated) |
| **Leaf Hash** | Poseidon t=2 (1 input), R_F=8, R_P=56 |
| **Interior Hash** | Poseidon t=3 (2 inputs), R_F=8, R_P=57 |
| **Field** | BN254 scalar field |
| **Padding** | `0xFF..FF` sentinel |
| **Nullifier** | `poseidon(Fr(key), Fr("ZKMist_V2_NULLIFIER"))` |

---

## Test Vectors

The project includes verified test vectors for cross-implementation validation:

| Component | Input | Expected Output (`halo2-base` sponge) |
|-----------|-------|----------------------------------------|
| Address derivation | Private key `0x0123...cdef` | `0xfcad0b19bb29d4674531d6f115237e16afce377c` |
| Leaf hash | Address above | `0x229aea1f7386e8e4fd3a84fe9ee12a1d16c480842d143416a34f28551fabae34` |

Cross-implementation consistency tests (address derivation, leaf hash, and CLI-vs-circuit native nullifier) live in [`cli/src/main.rs`](./cli/src/main.rs).

---

## Development

### Run Tests

```shell
# Rust tests
cargo test -p zkmist-merkle-tree
cargo test -p zkmist-circuits --lib
cargo test -p zkmist-cli --bin zkmist
cargo test -p zkmist-tools --features monitoring

# Heavy circuit tests (depth-26 MockProver + env-gated on-chain EVM round-trip)
cargo test --release -p zkmist-circuits
ZKMIST_RUN_CLAIM_ROUNDTRIP=1 cargo test --release -p zkmist-circuits \
    --test claim_evm_roundtrip -- --nocapture

# Solidity tests
cd contracts && forge test -vvv
```

### Lint

```shell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p zkmist-tools --features monitoring --all-targets -- -D warnings
cd contracts && forge fmt test/ --check
```

### Compute Merkle Root

```shell
cargo run --release -p zkmist-tools --bin compute-root -- /path/to/addresses.csv
```

### Regenerate Halo2Verifier.axiom.sol (only if the circuit changes)

The on-chain verifier is emitted by the axiom round-trip test under explicit
env gates (an ordinary test run never writes the file). Emit against the
**pinned ceremony SRS** — the only mode that produces a mainnet-sound verifier:

```shell
ZKMIST_RUN_CLAIM_ROUNDTRIP=1 \
ZKMIST_EMIT_VERIFIER=contracts/src/Halo2Verifier.axiom.sol \
ZKMIST_USE_PINNED_SRS=1 \
cargo test --release -p zkmist-circuits test_claim_circuit_evm_roundtrip -- --nocapture
```

### Check Pre-deployment Readiness

```shell
cargo run -p zkmist-tools --bin readiness
```

### Monitor Deployed Contracts

```shell
cargo run -p zkmist-tools --features monitoring --bin monitor -- <airdrop_address> --rpc https://mainnet.base.org --interval 60
```

### Benchmark Proving Pipeline

```shell
cargo run --release -p zkmist-cli --bin zkmist -- bench --tree-depth 4
```

---

## Deployment

```shell
# From repo root:
# 1. Set deployer key (needs ETH on Base for gas)
export PRIVATE_KEY=0x...

# 2. Deploy to testnet first (Base Sepolia)
./scripts/testnet-deploy.sh

# 3. After testnet validation, deploy to mainnet (Base) via gated script
#    (handles readiness check, broadcast, and optional Basescan verification)
CONFIRM_MAINNET_DEPLOY=yes BASESCAN_API_KEY=... ./scripts/mainnet-deploy.sh
```

---

## Data Availability

The eligibility list (~2.8 GB) is distributed via GitHub Releases with per-file SHA-256 integrity checks and a hardcoded Merkle root. For redundancy:

- The manifest root is hardcoded in `cli/src/constants.rs` — even if GitHub is compromised, the CLI will reject tampered data
- SHA-256 checksums are verified for each downloaded file
- The full Merkle tree root is recomputed during `zkmist fetch` (optional, `--no-verify` to skip)

**Recommendation for mirrors:** For censorship resistance, mirror the release shards to IPFS or another CDN alongside `v1.0.0-eligibility`; `zkmist fetch` verifies every shard against `manifest.json` SHA-256 checksums and the hardcoded `KNOWN_MERKLE_ROOT`.

## Relayer Support

Claims can be submitted by anyone (permissionless relaying). A third-party relayer can:
1. Receive a `zkmist_proof_*.json` file from a claimant
2. Submit the proof to the `ZKMAirdrop` contract, paying gas on behalf of the recipient
3. The recipient receives ZKM tokens regardless of who submitted the proof

The recipient address is bound inside the ZK proof — it cannot be changed by the relayer.

**Building a relayer:** A minimal relayer needs only:
- An Ethereum address with ETH on Base for gas
- The Alloy/ethers library to submit a `claim(bytes, bytes32, address)` transaction
- The proof JSON file from the claimant

No special permissions or contract setup is required.

## Security

| Property | Mechanism |
|----------|-----------|
| **No admin keys** | Nothing to compromise — contracts are fully immutable |
| **No double-claim** | Deterministic nullifier stored in on-chain mapping |
| **Front-running protected** | Recipient committed inside ZK proof |
| **Privacy** | Qualified address never appears on-chain; nullifier is a one-way hash |
| **Supply cap** | 10B ZKM max mint enforced on-chain; circulating supply can only decrease via burns |

---

## Status

> **⚠️ LIVE on Base mainnet — claims open, circuit NOT externally audited.**
> Current state, addresses, and open items: [STATUS.md](./STATUS.md).
> Deployment history: [DEPLOYMENT_RECORD.md](./DEPLOYMENT_RECORD.md).
> Measured numbers: [docs/benchmarks.md](./docs/benchmarks.md).

**What is true today (2026-12-05):**

- The three contracts are deployed and immutable on Base mainnet
  (`0x4c750652…Ae14a` airdrop / `0xdd602129…fe0e` token / `0x748a4524…786c`
  verifier) and have accepted real claims. No admin keys exist; nothing can be
  paused, upgraded, or clawed back.
- The production axiom claim circuit shapes advice columns for **k=21** (~1.69M
  cells) and proves/verifies on the **k=23** Plonk domain matching the
  deployed `Halo2Verifier.axiom.sol`: honest happy-path + negative forgery
  cases pass at production depth; the real-KZG prover round-trips through the
  exact on-chain verifier (revm) at **304,591 verifier-only gas**
  (**360,653** execution gas / **~404k** total tx gas in `ZKMAirdrop.claim()` —
  see [docs/benchmarks.md](./docs/benchmarks.md)).
- The KZG SRS trust root is the public PSE perpetual-powers-of-tau ceremony
  file (k=23), pinned by SHA-256 in `cli/src/constants.rs` and byte-confirmed
  against the beaconed ceremony transcript by `tools/src/verify_srs_from_ptau.rs`.
  The on-chain verifier artifact is byte-pinned by the readiness checker.
- Eligibility list release `v1.0.0-eligibility` (64,116,228 addresses, 2.76 GB)
  is live on GitHub Releases; the CLI verifies per-file SHA-256 and the pinned
  Merkle root on every `fetch`.

**What is still open:**

- **External audit** of the custom circuit surface — the pubkey byte-bridge
  (`secp_axiom.rs::field_point_to_le_bytes`), the Keccak chip
  (`keccak_axiom.rs`), the Poseidon/Merkle gadgets, and the three-pillar wiring
  (`claim_axiom.rs`). This is DEPLOYMENT.md Phase 1 and remains the only
  soundness blocker.
- Locking the real-proof → on-chain round-trip into CI: the Forge test
  (`ZKM.realroundtrip.t.sol`) is a hard gate that runs when `RUN_REAL_ROUNDTRIP=1`
  using a generated `contracts/fixtures/real_roundtrip.json` fixture, while
  CI's `rust-test-slow` job runs `ZKMIST_RUN_CLAIM_ROUNDTRIP=1 cargo test --release -p zkmist-circuits --test claim_evm_roundtrip`. Generate + run the Foundry gate before
  any trust-critical change:
  ```shell
  cargo run --release -p zkmist-cli -- gen-roundtrip-fixture
  RUN_REAL_ROUNDTRIP=1 forge test --match-contract RealRoundtrip -vvv
  ```
- Post-deployment monitoring (DEPLOYMENT.md Phase 7):
  ```shell
  cargo run --release -p zkmist-tools --features monitoring --bin monitor -- \
      0x4c750652C84Ce52215c093Bd693f63DefDbAe14a --rpc https://mainnet.base.org --interval 60
  ```

**A test count is not a security signal.** Halo2's `MockProver` only verifies
gates that exist; it cannot detect a *missing* constraint. The negative tests
cover the constraints that are present — the audit covers the ones that should
be. The current gate suite: `cargo test --release -p zkmist-circuits` (happy
path + negatives + depth-26 + real-KZG, green), `forge test` (77 tests,
green), and `cargo run -p zkmist-tools --bin readiness`.


## Tech Stack

| Component | Technology |
|-----------|------------|
| ZK Proofs | Axiom [halo2-base](https://github.com/axiom-crypto/halo2-lib) / `halo2-ecc` / `snark-verifier-sdk` (Halo2-KZG SHPLONK, BN254) |
| Merkle Tree | Poseidon sponge (`halo2-base` convention using BN254 Grain-LFSR parameters) |
| CLI | Rust, [clap](https://docs.rs/clap), [alloy](https://github.com/alloy-rs/alloy) |
| Smart Contracts | Solidity 0.8.28, [Foundry](https://book.getfoundry.sh/), [OpenZeppelin](https://openzeppelin.com/contracts/) |
| On-chain Verification | BN254 ecPairing precompile (address `0x08`) |
| Eligibility Data | [Google BigQuery](https://cloud.google.com/bigquery), GitHub Releases |

---

## License

MIT
