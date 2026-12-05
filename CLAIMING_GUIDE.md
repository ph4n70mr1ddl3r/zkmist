# ZKMist (ZKM) — Step-by-Step Claim Guide

> **Live on Base mainnet (Chain ID `8453`) — Open-Source & Unaudited.**
>
> ZKMist contracts (`ZKMAirdrop`, `ZKMToken`, `Halo2Verifier`) are deployed and immutable on Base mainnet with **no admin keys, no pause switch, and no upgrade path**. The stack has automated Rust and Foundry tests, **not** a formal third-party audit. Never paste your Ethereum private key into any website — ZKMist has **no official web claiming UI**; generate proofs locally from open-source code only.
>
> For circuit architecture and benchmarks, see [V2_PLAN.md](./V2_PLAN.md) and [docs/benchmarks.md](./docs/benchmarks.md).

A walkthrough for claiming **10,000 ZKM** tokens via the ZKMist Halo2-KZG privacy-preserving airdrop on Base.

---

## Table of Contents

1. [Overview & Live Contracts](#1-overview--live-contracts)
2. [Am I Eligible?](#2-am-i-eligible)
3. [Prerequisites](#3-prerequisites)
4. [Installation](#4-installation)
5. [Claiming Step-by-Step](#5-claiming-step-by-step)
   - [Step 1: Download the Eligibility List](#step-1-download-the-eligibility-list)
   - [Step 2: Check Your Eligibility](#step-2-check-your-eligibility)
   - [Step 3: Generate Your ZK Proof](#step-3-generate-your-zk-proof)
   - [Step 4: Submit Your Claim](#step-4-submit-your-claim)
   - [Step 5: Verify Your Tokens](#step-5-verify-your-tokens)
6. [Privacy Best Practices](#6-privacy-best-practices)
7. [Using a Relayer](#7-using-a-relayer)
8. [Troubleshooting](#8-troubleshooting)
9. [FAQ](#9-faq)

---

## 1. Overview & Live Contracts

**ZKMist (ZKM)** is a community-owned, privacy-preserving ERC-20 token on **Base** (chain ID `8453`).

- **64,116,228** Ethereum mainnet addresses are eligible
- Each claimant receives exactly **10,000 ZKM** (`10,000 * 10^18` wei)
- Claims are **anonymous** — your qualifying address is never revealed on-chain
- **First-come, first-served** — capped at **1,000,000 claims** (10B ZKM max theoretical supply)
- Claim deadline: **2027-01-01 00:00:00 UTC** (`1798761600`)
- No team allocation, no investors, no pre-mine, and no admin functions

| Component | Base Mainnet Value |
|-----------|--------------------|
| **ZKMAirdrop** | [`0x4c750652C84Ce52215c093Bd693f63DefDbAe14a`](https://basescan.org/address/0x4c750652C84Ce52215c093Bd693f63DefDbAe14a) |
| **ZKMToken (ZKM)** | [`0xdd602129a871558d83c2517dc0e891db8f7efe0e`](https://basescan.org/address/0xdd602129a871558d83c2517dc0e891db8f7efe0e) |
| **Halo2Verifier** | [`0x748a45244865a393f8b6300a3d1c7c15fb7b786c`](https://basescan.org/address/0x748a45244865a393f8b6300a3d1c7c15fb7b786c) |
| **Merkle Root** | `0x00cf0fa589ba3f949eec2774dca17df0c00a99497b31d70b76767d4dba38c0ba` |
| **Deploy Block** | `48275440` (2026-07-06) |

---

## 2. Am I Eligible?

You are eligible if your Ethereum L1 mainnet address meets **both** criteria:

| Criterion | Requirement |
|-----------|-------------|
| **Total gas fees paid** | **>= 0.004 ETH** (cumulative, across successful Ethereum mainnet transactions) |
| **Cutoff date** | Before **2026-01-01 00:00:00 UTC** |

> **Note:** Only Ethereum L1 mainnet transactions count (not L2s). Only successful transactions are included.
>
> **Contract wallets** (Safes, multisigs, EIP-7702 smart accounts without an EOA key you control, etc.) may appear in the list, but **cannot claim** because proving requires knowledge of an ECDSA secp256k1 private key whose Ethereum address matches the Merkle leaf.

The eligibility dataset is published on GitHub Releases under tag `v1.0.0-eligibility`. You'll download it in Step 1 and check addresses offline in Step 2.

---

## 3. Prerequisites

### 3.1 Hardware & Disk

| Resource | Recommended Minimum |
|----------|---------------------|
| **RAM** | **~24–32 GB free** for mainnet proving (`k=23` production SRS domain peaks at **~20+ GiB RAM** during keygen/proving; the streaming Merkle build needs ~4–6 GB) |
| **Disk space** | **~6 GB free** (~2.8 GB eligibility CSV shards + ~1.00 GiB KZG SRS `~/.zkmist/cache/v2_axiom_srs.bin` + proof/cache files) |
| **Internet** | Needed for the one-time ~2.8 GB eligibility download, ~1.00 GiB KZG SRS download, and submitting the transaction |

> See [docs/benchmarks.md](./docs/benchmarks.md) for why the mainnet verifier requires proving against the `k=23` KZG SRS domain (~20+ GiB RAM) rather than the smaller `k=21` dev SRS (~5.5 GiB).

### 3.2 Software

| Tool | How to install |
|------|---------------|
| **Rust** (stable toolchain) | `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \| sh` |
| **Git** | Pre-installed on most systems (`git clone --recursive https://github.com/ph4n70mr1ddl3r/zkmist.git`) |
| **Foundry** (optional) | Only needed if you want to run local EVM verification (`zkmist verify`) or manual `cast send` submission |

### 3.3 Base Chain Setup

To submit a claim directly (without a relayer), you need:

- **A Base RPC URL** — defaults to `https://mainnet.base.org`, or pass `--rpc-url <URL>` (Alchemy, Infura, QuickNode, self-hosted node, etc.)
- **A small amount of ETH on Base** — a full `ZKMAirdrop.claim()` call uses **~360,653 execution gas (~404k total tx gas)** (roughly $0.03–$0.20 depending on Base gas fees; holding ~$1 in Base ETH is plenty)
- **A Base wallet private key to pay gas** — this should be a **fresh** Base wallet, completely separate from your qualifying L1 address

---

## 4. Installation

### 4.1 Clone the Repository

```shell
git clone --recursive https://github.com/ph4n70mr1ddl3r/zkmist.git
cd zkmist
```

### 4.2 Build the CLI

```shell
cargo build --release -p zkmist-cli
```

This compiles `./target/release/zkmist` with Halo2-KZG proving support built in (first compile takes a few minutes).

### 4.3 Verify Installation

```shell
./target/release/zkmist --help
```

You should see the subcommands: `fetch`, `prove`, `submit`, `verify`, `check`, `status`, `bench`, `gen-roundtrip-fixture`.

---

## 5. Claiming Step-by-Step

### Step 1: Download the Eligibility List

```shell
./target/release/zkmist fetch
```

**What happens:**
1. Downloads `manifest.json` from GitHub Release `v1.0.0-eligibility` and verifies `manifest.merkleRoot` against the compiled-in `KNOWN_MERKLE_ROOT` (`0x00cf0fa589ba3f949eec2774dca17df0c00a99497b31d70b76767d4dba38c0ba`).
2. Downloads the sharded eligibility `.csv` files (~2.8 GB total) into `~/.zkmist/eligibility/` and checks every file's SHA-256 hash against the manifest.
3. Unless `--no-verify` is passed, builds the full depth-26 `halo2-base` Poseidon Merkle tree across all `64,116,228` addresses (~5–10 minutes multicore, ~4–6 GB RAM) to independently verify the Merkle root.

> To skip the full-tree root recomputation while still verifying the compiled-in manifest root and every shard's SHA-256 digest, pass `--no-verify`:
> ```shell
> ./target/release/zkmist fetch --no-verify
> ```

---

### Step 2: Check Your Eligibility

Verify completely offline whether an Ethereum address is included:

```shell
./target/release/zkmist check 0xYourEthereumAddress
```

**Outputs:**
- `✅ ELIGIBLE (found at index <N>)` — proceed to Step 3.
- `❌ NOT ELIGIBLE` — the address did not meet `>= 0.004 ETH` cumulative L1 gas before `2026-01-01 00:00:00 UTC`.

> Mixed-case addresses are checked for valid EIP-55 checksums. The check is 100% local and sends no network requests.

---

### Step 3: Generate Your ZK Proof

Generate the Halo2-KZG proof locally:

```shell
./target/release/zkmist prove
```

Or read the claimant private key from a `chmod 600` file instead of the hidden terminal prompt:

```shell
./target/release/zkmist prove --key-file /path/to/claimant.key
```

**What happens step-by-step:**

1. **Credentials `[1/4]`** — Enter the 32-byte secp256k1 private key of your **eligible** Ethereum address (hidden terminal prompt if `--key-file` is omitted).
   > **⚠️ Security advice:** Your private key never leaves your machine, **but** always treat key entry carefully: read [circuits/src/claim_axiom.rs](./circuits/src/claim_axiom.rs) and [cli/src/halo2_prover_axiom.rs](./cli/src/halo2_prover_axiom.rs) before entering high-value keys, or move assets out of that address before claiming. Hardware wallets cannot supply the raw secp256k1 scalar needed inside the ZK circuit.
2. **Merkle proof `[2/4]`** — If you already generated a Merkle proof for this address before, loads `~/.zkmist/proofs/merkle_proof_<address>.bin`. Otherwise builds the depth-26 Merkle path streaming (~5–10 min on first run, ~4–6 GB RAM), caches it, verifies it locally against the Merkle root, and prints your nullifier.
3. **Recipient `[3/4]`** — Enter the Base recipient address (mixed-case addresses validate EIP-55 checksum; zero address is rejected).
   > **⚠️ IRREVOCABLE:** The recipient and nullifier are bound inside the ZK proof. After submission, `10,000 ZKM` mints directly to that recipient and that nullifier can never claim again.
4. **Proving `[4/4]`** — Downloads and SHA-256-verifies the universal PSE perpetual powers-of-tau SRS (`~/.zkmist/cache/v2_axiom_srs.bin`, `~1.00 GiB`) on first run if not yet cached, performs keygen + SHPLONK proof generation on the `k=23` Plonk domain (`~20+ GiB RAM`), verifies `nullifier_result == nullifier`, and atomically writes the proof file with `0600` permissions.

**Output location:** `~/.zkmist/proofs/zkmist_proof_<timestamp>.json`

#### V2 Proof File Format

```json
{
  "version": 2,
  "proofFormatVersion": 2,
  "proof": "<1376-byte hex without 0x>",
  "journal": "",
  "nullifier": "<32-byte hex without 0x>",
  "recipient": "<20-byte hex without 0x>",
  "claimAmount": "10000000000000000000000",
  "contractAddress": "0x4c750652C84Ce52215c093Bd693f63DefDbAe14a",
  "chainId": 8453
}
```

#### Optional: Verify Locally Before Spending Gas

If you have the repository source tree and Foundry (`forge`) installed, you can simulate the exact Base `Halo2Verifier` bytecode locally in `revm`:

```shell
./target/release/zkmist verify ~/.zkmist/proofs/zkmist_proof_<timestamp>.json
```

---

### Step 4: Submit Your Claim

#### Option A: Direct Submission via CLI

Submit using a fresh Base wallet funded with a small amount of Base ETH:

```shell
./target/release/zkmist submit ~/.zkmist/proofs/zkmist_proof_<timestamp>.json
```

With an explicit RPC endpoint and a `chmod 600` key file for your **Base gas-payer wallet** (avoid `--private-key` on shared machines because CLI arguments appear in shell history and process lists):

```shell
./target/release/zkmist submit ~/.zkmist/proofs/zkmist_proof_<timestamp>.json \
  --rpc-url https://mainnet.base.org \
  --key-file /path/to/base-gas-payer.key
```

Before signing or broadcasting, `zkmist submit` checks:
- Connected RPC chain ID is `8453`
- Proof `version == 2`, `proofFormatVersion == 2`, `chainId == 8453`, `contractAddress == 0x4c750652C84Ce52215c093Bd693f63DefDbAe14a`
- Nullifier is non-zero and `< f_q`, recipient is non-zero, proof byte length is within bounds
- On-chain pre-flight checks (`isClaimed(nullifier)` is false and `isClaimWindowOpen()` is true)
- Gas estimation does not revert on-chain

> **Privacy note:** The `tx.sender` (gas payer) is permanently recorded on-chain alongside your recipient and nullifier. Do **not** pay gas from an exchange-KYC wallet or from any wallet linked to your eligible L1 address.

#### Option B: Use a Relayer

You can hand the proof JSON to any permissionless relayer or submit it from an unlinked wallet you control. A relayer can see your `proof`, `nullifier`, and `recipient`, and **cannot** change the recipient, steal your `10,000 ZKM`, or recover your qualifying L1 address.

#### Option C: Manual Submission (`cast`)

`ZKMAirdrop.claim` takes **3 arguments**: `claim(bytes proof, bytes32 nullifier, address recipient)`:

```shell
cast send 0x4c750652C84Ce52215c093Bd693f63DefDbAe14a \
  "claim(bytes,bytes32,address)" \
  "0x$(jq -r .proof ~/.zkmist/proofs/zkmist_proof_<timestamp>.json)" \
  "0x$(jq -r .nullifier ~/.zkmist/proofs/zkmist_proof_<timestamp>.json)" \
  "0x$(jq -r .recipient ~/.zkmist/proofs/zkmist_proof_<timestamp>.json)" \
  --rpc-url https://mainnet.base.org \
  --private-key 0xYourBaseGasWalletKey
```

---

### Step 5: Verify Your Tokens

1. Inspect your transaction receipt on [basescan.org](https://basescan.org) — a successful claim emits:
   `Claimed(bytes32 indexed nullifier, uint256 amount, address indexed recipient, uint256 totalClaims)`
2. Add the **ZKM** token to your wallet:
   - **Token Contract:** `0xdd602129a871558d83c2517dc0e891db8f7efe0e`
   - **Symbol:** `ZKM`
   - **Decimals:** `18`
3. Check global airdrop progress anytime:
   ```shell
   ./target/release/zkmist status --rpc-url https://mainnet.base.org
   ```

---

## 6. Privacy Best Practices

| # | Practice | Why |
|---|----------|-----|
| **1** | **Use a fresh Base recipient address** | Prevents linking ZKM tokens to any existing on-chain identity |
| **2** | **Fund gas independently** | Avoid sending Base ETH from your eligible L1 address or KYC'd accounts to your recipient/submitter |
| **3** | **Use a VPN or Tor when submitting** | Public Base RPCs and relayers can log the submitter's IP address |
| **4** | **Verify locally (`zkmist verify`)** | Validates the proof against the exact verifier bytecode without hitting an RPC or broadcasting a revert |
| **5** | **Do not mix timing / metadata** | Wait before moving freshly claimed ZKM or bridging directly back to linked accounts |
| **6** | **Never share proof JSON publicly before submission** | Proof files contain your nullifier; share only with a relayer you want to submit for you |
| **7** | **Prefer `--key-file` (mode `0600`) or hidden prompt** | Avoids putting private keys into shell history or `ps` output via `--private-key` |

### What Is Public vs. Private

| Visible on-chain | Remains hidden |
|------------------|----------------|
| Halo2-KZG proof bytes (`1376` bytes) | Your qualifying Ethereum L1 address |
| Nullifier (Poseidon hash of your private key) | Your private key |
| Recipient address (`recipient`) | Your Merkle leaf index / path |
| Gas-payer (`msg.sender`) | Direct link between qualifying L1 address and recipient |

---

## 7. Using a Relayer

Because `ZKMAirdrop.claim(proof, nullifier, recipient)` binds `recipient` inside the zero-knowledge proof's public inputs (`[merkleRoot, nullifier, recipient, chain_id]`), **submission is permissionless**:

```
Claimant (local)                  Relayer                      Base Mainnet
  │                                 │                               │
  │  Send proof JSON ─────────────▶ │                               │
  │                                 │  claim(proof, null, recip) ─▶ │
  │                                 │  (pays Base ETH gas)          │
  │                                 │  ◀── mints 10,000 ZKM ──────▶ recipient
```

- A relayer **cannot** alter `recipient`, `nullifier`, or `chain_id` without invalidating the Halo2 proof.
- Before trusting a third-party relayer, remember the relayer learns your `recipient`, `nullifier`, IP address (if not using Tor/VPN), and submission timestamp.

---

## 8. Troubleshooting

| Problem | Cause & Fix |
|---------|-------------|
| `cargo: command not found` | Install Rust via `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \| sh` and reload your shell (`source "$HOME/.cargo/env"`). |
| Process killed (`SIGKILL` / OOM) during `zkmist prove` | Mainnet `k=23` KZG keygen/proving requires **~20+ GiB free RAM**. Close other heavy applications, add fast swap only as a last resort (slow), or prove on a 32 GB+ RAM machine. |
| `Merkle root mismatch` during `fetch` or `prove` | Local eligibility data or cached manifest doesn't match `KNOWN_MERKLE_ROOT`. Remove corrupted files in `~/.zkmist/eligibility/` and re-run `./target/release/zkmist fetch`. |
| First `zkmist prove` takes long or downloads ~1.00 GiB | First run downloads `v2_axiom_srs.bin` (~1.00 GiB, SHA-256 verified) to `~/.zkmist/cache/` and builds + caches `merkle_proof_<addr>.bin` (~5–10 min). Subsequent runs skip the SRS download and reuse cached Merkle proofs. |
| `Proof verification FAILED` or `Invalid proof` | Run `./target/release/zkmist verify <proof.json>` locally. Confirm you didn't build with `ZKMIST_DEV_SRS=1` or `ZKMIST_ALLOW_CUSTOM_ROOT=1` — mainnet only accepts real `k=23` PSE SRS proofs against the Base mainnet root. |
| `Gas estimation reverted` in `submit` | Check `zkmist status`, ensure the nullifier has not already been claimed (`Already claimed`), and verify with `zkmist verify`. |
| `RPC chain ID mismatch` | Your `--rpc-url` is not serving Base mainnet (`8453`). Point `--rpc-url` to a Base mainnet RPC. |

---

## 9. FAQ

### Q: Can I claim multiple times with different eligible addresses?

**Yes.** Each eligible L1 address you control has a distinct nullifier and can claim `10,000 ZKM` once, subject to the global `1,000,000`-claim cap and the `2027-01-01 00:00:00 UTC` deadline.

### Q: Why does mainnet proving need ~20+ GiB RAM when benchmarks mention `k=21`?

Circuit columns are shaped for `k=21` (`~1.69M` cells), **but** the deployed immutable Base mainnet `Halo2Verifier.axiom.sol` runs on the `k=23` Plonk domain (`n = 2^23`) matched to the universal `k=23` PSE KZG SRS (`params-k23.bin`). Proving must therefore run without SRS downsizing to satisfy the deployed verifier. See [docs/benchmarks.md](./docs/benchmarks.md) for details.

### Q: What happens to unclaimed tokens?

**Nothing is ever minted unless claimed.** Total supply equals `10,000 * totalClaims - burned`. If fewer than `1,000,000` claims occur before `2027-01-01 00:00:00 UTC`, unminted tokens remain unminted forever.

### Q: Are the smart contracts or circuits audited?

**No.** All smart contracts (`contracts/src/`) and circuits (`circuits/src/`) are open-source and tested via Foundry (`77` default tests + opt-in real-KZG roundtrip suite) and Rust unit/integration tests, but have **not** undergone a formal third-party security audit.

### Q: What if I lose my proof JSON file?

Before submitting, you can simply run `zkmist prove` again (your cached `~/.zkmist/proofs/merkle_proof_<address>.bin` will skip rebuilding the tree). Once submitted on-chain, the nullifier is spent and cannot claim again.

---

## Quick Reference

```shell
# 1. Build
git clone --recursive https://github.com/ph4n70mr1ddl3r/zkmist.git
cd zkmist
cargo build --release -p zkmist-cli

# 2. Fetch eligibility (~2.8 GB)
./target/release/zkmist fetch

# 3. Check an address locally
./target/release/zkmist check 0xYourEthereumAddress

# 4. Generate proof (~/.zkmist/proofs/zkmist_proof_<timestamp>.json)
./target/release/zkmist prove

# 5. Optionally verify locally against Base verifier bytecode (requires Foundry)
./target/release/zkmist verify ~/.zkmist/proofs/zkmist_proof_<timestamp>.json

# 6. Submit to Base mainnet from a fresh gas-payer wallet
./target/release/zkmist submit ~/.zkmist/proofs/zkmist_proof_<timestamp>.json --key-file /path/to/base-gas.key

# 7. Check live claim progress
./target/release/zkmist status
```

---

## Resources

- **Deployment Record:** [DEPLOYMENT_RECORD.md](./DEPLOYMENT_RECORD.md)
- **Security Model & Disclosed Risks:** [SECURITY.md](./SECURITY.md)
- **Benchmarks & SRS Sizing:** [docs/benchmarks.md](./docs/benchmarks.md), [docs/kzg-srs.md](./docs/kzg-srs.md)
- **Architecture:** [V2_PLAN.md](./V2_PLAN.md)
- **Contributing:** [CONTRIBUTING.md](./CONTRIBUTING.md)
