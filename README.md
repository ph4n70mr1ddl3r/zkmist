# ZKMist (ZKM)

**Fully community-owned, privacy-preserving ERC-20 token on Base.**

[![Chain](https://img.shields.io/badge/chain-Base-0052FF)](https://base.org)

> **⚠️ LIVE on Base mainnet (since 2026-07-06) — the ZK circuit is NOT externally audited.** The contracts ([DEPLOYMENT_RECORD.md](./DEPLOYMENT_RECORD.md)) are immutable and accepting claims (10,000 ZKM each, until 2027-01-01). The axiom Halo2-KZG circuit verifies at production **k=21** (honest happy-path + four negative forgery cases reject; the real-KZG prover and the on-chain verifier round-trips pass), and the soundness-critical **wiring between the secp256k1 scalar, the Keccak-derived address, and the nullifier is constrained** (leaf↔address, nullifier↔scalar, pubkey↔Keccak-input). However, the custom pubkey byte-bridge / Keccak / Poseidon-Merkle gadgets and the three-pillar wiring **have not been independently audited** — treat claims accordingly. The committed-verifier on-chain round-trip (`contracts/test/ZKM.realroundtrip.t.sol`) is an opt-in gate (`RUN_REAL_ROUNDTRIP=1`) with an intentionally-uncommitted fixture, so the end-to-end "real proof mints on-chain" property is not yet locked into CI. The KZG SRS is pinned and its provenance is byte-confirmed against the public ceremony transcript (`tools/src/verify_srs_from_ptau.rs`); the on-chain verifier is the real axiom one, byte-pinned by the readiness checker. The secp256k1 scalar multiplication runs on **halo2-ecc's audited chips**. See [STATUS.md](./STATUS.md) for live state, [SECURITY.md](./SECURITY.md), [DEPLOYMENT.md](./DEPLOYMENT.md), and [V2_PLAN.md](./V2_PLAN.md) for architecture.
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
- **~8 GB free RAM** for proof generation. The axiom k=21 real-KZG path peaks ≈**5.5 GiB** (measured 2026-12-05 — see [docs/benchmarks.md](./docs/benchmarks.md)); the first `prove`/`fetch` also builds the 2^26 Poseidon tree (~5–10 min, ~4–6 GB RAM). The historical "~32 GiB required" figure referred to the retired PSE k=23 circuit and no longer applies.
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
| **Claim** | **304,591** | ~cents (e.g. ≈$0.09 at 0.1 gwei, $3k/ETH) |
| **Full Deploy (3 contracts)** | **4,542,049** | (verifier 2.29M + token 1.14M + airdrop 1.10M) |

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

Public inputs: `[merkleRoot, nullifier, recipient]`. No journal — inputs are direct calldata.

**Soundness:** `field_mul` / `field_add_carried` / `field_sub` in the secp256k1
gadget reduce their wide products modulo the secp256k1 field prime using sound
integer carry chains (`carry_chain_columns`, final carry-out constrained to 0)
plus a witnessed quotient `q` with `result + q·p = V` and a canonicalization
proof `result < p` (`reduce_canonical_mod_p`) — the same strategy as audited
non-native libraries (`halo2wrong`, `scroll-tech/halo2-secp256k1`). (An earlier
Schwartz–Zippel product check was reverted as mathematically incorrect for
base-2^64 limbs.) The k=23 MockProver confirmation of this gadget is a pending
pre-deployment gate; see [DEPLOYMENT.md](./DEPLOYMENT.md) Phase 0.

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

| Component | Input | Expected Output |
|-----------|-------|-----------------|
| Address derivation | Private key `0x0123...cdef` | `0xfcad0b19bb29d4674531d6f115237e16afce377c` |
| Leaf hash | Address above | `0x1b074e636009c422c17f904b91d117b96f506bc28f55c428ccdbe5e80d4d18e9` |
| Interior hash | `poseidon(Fr(1), Fr(2))` | `0x115cc0f5e7d690413df64c6b9662e9cf2a3617f2743245519e19607a4417189a` |

---

## Development

### Run Tests

```shell
# Rust unit tests (fast)
cargo test -p zkmist-merkle-tree
cargo test -p zkmist-circuits
cargo test -p zkmist-cli --bin zkmist

# Heavy circuit tests (production depth-26 + real-KZG round-trip run as part
# of the default suite in release mode; the on-chain EVM round-trip is
# env-gated:
ZKMIST_RUN_CLAIM_ROUNDTRIP=1 cargo test --release -p zkmist-circuits \
    --test claim_evm_roundtrip -- --nocapture

# Solidity tests
cd contracts && forge test -vvv
```

### Lint

```shell
cargo fmt --all -- --check
cargo clippy --workspace -- -D warnings
cd contracts && forge fmt --check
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
cargo run -p zkmist-tools --bin monitor -- <airdrop_address> --rpc https://mainnet.base.org --interval 60
```

### Benchmark Proving Pipeline

```shell
cargo run --release -p zkmist-cli --bin zkmist -- bench --tree-depth 4
```

---

## Deployment

```shell
cd contracts

# 1. Set deployer key (needs ETH on Base for gas)
export PRIVATE_KEY=0x...

# 2. Deploy to testnet first (Base Sepolia)
./scripts/testnet-deploy.sh

# 3. After testnet validation, deploy to mainnet (Base)
forge script script/Deploy.s.sol --rpc-url https://mainnet.base.org --broadcast

# 4. Verify contracts
forge verify-contract <address> Halo2Verifier --chain base
forge verify-contract <address> ZKMToken --chain base
forge verify-contract <address> ZKMAirdrop --chain base

# 5. Update AIRDROP_CONTRACT in cli/src/constants.rs
```

---

## Data Availability

The eligibility list (~2.8 GB) is distributed via GitHub Releases with per-file SHA-256 integrity checks and a hardcoded Merkle root. For redundancy:

- The manifest root is hardcoded in `cli/src/constants.rs` — even if GitHub is compromised, the CLI will reject tampered data
- SHA-256 checksums are verified for each downloaded file
- The full Merkle tree root is recomputed during `zkmist fetch` (optional, `--no-verify` to skip)

**Recommendation for mirrors:** After initial release, consider mirroring the eligibility list to IPFS or another CDN for censorship resistance. The `zkmist fetch` command supports multiple download sources with automatic fallback.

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
- The production axiom claim circuit verifies at **k=21**: honest happy-path +
  four negative forgery cases reject at production depth; the real-KZG prover
  round-trips through the exact on-chain verifier (revm) at
  **304,591 gas per claim** (see [docs/benchmarks.md](./docs/benchmarks.md)).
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
  soundness blocker. The secp256k1 scalar multiplication itself runs on
  halo2-ecc's audited chips.
- Locking the real-proof → on-chain round-trip into CI: the Forge test
  (`ZKM.realroundtrip.t.sol`) is a hard gate but opt-in (`RUN_REAL_ROUNDTRIP=1`)
  because its fixture is a gitignored build artifact. Generate + run it before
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
path + 4 negatives + depth-26 + real-KZG, green), `forge test` (71 tests,
green), and `cargo run -p zkmist-tools --bin readiness`.


## Tech Stack

| Component | Technology |
|-----------|------------|
| ZK Proofs | [Halo2-KZG](https://github.com/privacy-scaling-explorations/halo2) (PLONKish, BN254) |
| Merkle Tree | Poseidon hash (BN254) via [light-poseidon](https://github.com/dmpierre/poseidon) v0.4 |
| CLI | Rust, [clap](https://docs.rs/clap), [alloy](https://github.com/alloy-rs/alloy) |
| Smart Contracts | Solidity 0.8.28, [Foundry](https://book.getfoundry.sh/), [OpenZeppelin](https://openzeppelin.com/contracts/) |
| On-chain Verification | BN254 ecPairing precompile (address `0x08`) |
| Eligibility Data | [Google BigQuery](https://cloud.google.com/bigquery), GitHub Releases |

---

## License

MIT
