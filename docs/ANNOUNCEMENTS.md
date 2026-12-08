# ZKMist Launch Announcements

Ready-to-copy announcements verified against the live **Base mainnet (`8453`)** deployment:

- **`ZKMAirdrop`**: `0x4c750652C84Ce52215c093Bd693f63DefDbAe14a`
- **`ZKMToken`**: `0xdd602129a871558d83c2517dc0e891db8f7efe0e`
- **`Halo2Verifier`**: `0x748a45244865a393f8b6300a3d1c7c15fb7b786c`
- **Merkle Root**: `0x00cf0fa589ba3f949eec2774dca17df0c00a99497b31d70b76767d4dba38c0ba`
- **Eligibility**: `64,116,228` Ethereum mainnet addresses (`>= 0.004 ETH` gas before `2026-01-01`)
- **Tokenomics**: `10,000 ZKM` per claim × `1,000,000` max claims = `10,000,000,000 ZKM` max supply, deadline `2027-01-01 00:00:00 UTC`
- **On-chain claim gas**: ~361k execution gas (~404k total tx gas on Base)
- **SRS**: PSE Perpetual Powers of Tau `ppot_0080_23.ptau` (beaconed at Ethereum slot `7,325,000`, SHA-256 `fbf3a497b2e2455f72647da0094389b49bd0726c44f28cbbff169ff9d254efed`)

---

## 1. X / Twitter Thread

**Tweet 1 (Hook)**
```text
ZKMist ($ZKM) is live on @base mainnet.

A 100% fair-launch, zero-knowledge airdrop for 64,116,228 Ethereum mainnet addresses—claimable privately using client-side Halo2-KZG proofs without ever linking your Ethereum wallet to your Base recipient address.

No premine. No team allocation. No admin keys. Fully immutable. 🧵👇
```

**Tweet 2 (How it works)**
```text
How it works:
You prove locally on your own machine—using a Halo2-KZG (SHPLONK) circuit—that:
• You control a private key whose Ethereum address is in the depth-26 Poseidon Merkle tree
• Your nullifier is derived from that key (preventing double-claims)
• Your chosen recipient & Base chain ID (8453) are bound to the proof

Your eligible Ethereum address is NEVER revealed on-chain.
```

**Tweet 3 (Eligibility & Tokenomics)**
```text
Eligibility & Supply:
• Snapshot: 64,116,228 Ethereum addresses that spent ≥ 0.004 ETH in gas before Jan 1, 2026
• Allocation: 10,000 ZKM per claim
• Cap: 1,000,000 claims (10B ZKM max supply, 100% claimable, FCFS)
• Deadline: Jan 1, 2027 (00:00 UTC)
• On-chain verification: ~361k execution gas (~404k total tx gas on Base)
```

**Tweet 4 (Verified Mainnet Contracts — Base 8453)**
```text
Deployed & immutable on Base mainnet (no owner, no pause, no proxy):
• ZKMAirdrop: 0x4c750652C84Ce52215c093Bd693f63DefDbAe14a
• ZKMToken: 0xdd602129a871558d83c2517dc0e891db8f7efe0e
• Halo2Verifier: 0x748a45244865a393f8b6300a3d1c7c15fb7b786c
• Merkle Root: 0x00cf0fa589ba3f949eec2774dca17df0c00a99497b31d70b76767d4dba38c0ba
```

**Tweet 5 (Trust & Security Transparency)**
```text
Security & transparency:
• 100% open source (Rust + Foundry): https://github.com/ph4n70mr1ddl3r/zkmist
• Universal PSE Perpetual Powers of Tau SRS (round 0080, beaconed at Eth slot 7,325,000)—independently verifiable against ppot_0080_23.ptau
• ⚠️ No formal third-party audit yet—verify the code yourself, build the CLI from source, and never enter a private key on any website.
```

**Tweet 6 (How to check & claim)**
```text
Check eligibility & claim locally via CLI:
1. Build from source (cargo build --release -p zkmist-cli)
2. zkmist fetch (downloads & verifies the eligibility snapshot)
3. zkmist check <your-eth-address>
4. zkmist prove (runs offline on your machine)
5. zkmist submit <proof.json> (from any funded Base address or relayer)

Full repo & verification tools: https://github.com/ph4n70mr1ddl3r/zkmist
```

---

## 2. Reddit (`r/ethereum`, `r/ethdev`, `r/zkp`, `r/Base`)

**Title:**
```text
ZKMist: Live immutable Halo2-KZG anonymous airdrop on Base for 64.1M Ethereum addresses (open-source, 0% premine)
```

**Body:**
```markdown
Hi everyone,

I've deployed **ZKMist**, an open-source, privacy-preserving token airdrop on **Base mainnet (`8453`)** using client-side **Halo2-KZG (SHPLONK)** proofs.

Any of the **64,116,228 Ethereum mainnet addresses** that spent `>= 0.004 ETH` in gas fees prior to `2026-01-01` can claim **10,000 ZKM** to a fresh Base address **without revealing which Ethereum address is claiming**.

GitHub: https://github.com/ph4n70mr1ddl3r/zkmist

---

#### Architecture & Cryptography
- **Circuit stack:** Axiom's `halo2-base` / `halo2-ecc` (v0.5.3) + `snark-verifier` SHPLONK EVM verifier.
- **In-circuit statement:**
  1. Enforces `K < n_secp256k1` and derives uncompressed pubkey `K · G` (`halo2-ecc`)
  2. Computes `Keccak-256(pubkey)[12..32]` -> Ethereum address
  3. Verifies a **depth-26 Poseidon Merkle proof** (`halo2-base` sponge) against the on-chain root
  4. Computes deterministic nullifier `Poseidon(K mod p_BN254, "ZKMist_V2_NULLIFIER")`
  5. Constrains non-zero `uint160` recipient and exposes 4 public inputs: `[merkleRoot, nullifier, recipient, chain_id]` (blocking front-running and cross-chain replay)
- **Trusted setup:** Uses the public **PSE Perpetual Powers of Tau** universal ceremony SRS (`ppot_0080_23.ptau`, beaconed at Ethereum beacon slot `7,325,000`, SHA-256 `fbf3a497b2e2455f72647da0094389b49bd0726c44f28cbbff169ff9d254efed`). The repo includes `verify-srs-from-ptau` so anyone can independently verify every tau-power and G2 point against the public ceremony transcript.
- **On-chain cost:** `ZKMAirdrop.claim()` executes in ~361k gas (~404k total tx gas on Base).

#### Tokenomics & Rules
- **100% claimable:** `10,000 ZKM` × `1,000,000` max claims = `10,000,000,000 ZKM` max supply.
- **No premine, no team/VC allocation, no admin/owner/pause/upgrade.** `ZKMToken` (`ERC20` + `ERC20Burnable`) has an immutable `minter` pointing permanently to `ZKMAirdrop`.
- **Deadline:** `2027-01-01 00:00:00 UTC` (or when 1,000,000 claims are reached, FCFS).

#### Deployed Base Mainnet Contracts (`chainId = 8453`)
- **ZKMAirdrop:** `0x4c750652C84Ce52215c093Bd693f63DefDbAe14a`
- **ZKMToken (`ZKM`):** `0xdd602129a871558d83c2517dc0e891db8f7efe0e`
- **Halo2Verifier:** `0x748a45244865a393f8b6300a3d1c7c15fb7b786c`
- **Merkle Root:** `0x00cf0fa589ba3f949eec2774dca17df0c00a99497b31d70b76767d4dba38c0ba`

#### Security & Privacy Caveats (Please Read)
- **Unaudited:** The circuits and contracts have **not** undergone a formal third-party audit, and the contracts are immutable. Please inspect the code before interacting.
- **Private key handling:** Proving requires the eligible address's private key locally in the CLI (it never leaves your machine). **Never enter your private key into any website.** Build `zkmist-cli` from source, prefer an eligible address with no remaining funds (or an air-gapped machine), and submit the generated proof JSON from a separate, unlinked Base address.
- **Network/gas privacy:** To preserve anonymity, fund your fresh Base recipient/submitter wallet from an unlinked source (e.g., CEX withdrawal or bridge) and consider routing RPC submission over VPN/Tor.
- **Hardware note:** Because the deployed verifier uses the universal `k = 23` SRS domain directly, proving is memory-intensive (~20+ GiB RAM)—make sure you have sufficient memory before running `zkmist prove`.

Feedback, independent SRS/bytecode verifications, and PRs on the CLI/tooling are very welcome!
```

---

## 3. Bitcointalk `[ANN]` Post (BBCode)

> **LIVE:** https://bitcointalk.org/index.php?topic=5602128

```bbcode
[center][size=18pt][b]ZKMist ($ZKM) — Privacy-Preserving Halo2-KZG Airdrop on Base[/b][/size]
[b]No Premine • No Team Allocation • No Admin Keys • 100% Open-Source & Immutable[/b]

[url=https://github.com/ph4n70mr1ddl3r/zkmist][b]GitHub Repository[/b][/url] | [url=https://basescan.org/address/0x4c750652C84Ce52215c093Bd693f63DefDbAe14a][b]ZKMAirdrop on Basescan[/b][/url] | [url=https://basescan.org/token/0xdd602129a871558d83c2517dc0e891db8f7efe0e][b]ZKMToken on Basescan[/b][/url][/center]

[hr]

[size=13pt][b]Overview[/b][/size]
[b]ZKMist[/b] is a live, immutable zero-knowledge airdrop deployed on [b]Base mainnet (Chain ID: 8453)[/b].

[b]64,116,228 Ethereum mainnet addresses[/b] that spent at least [b]0.004 ETH[/b] in gas fees before [b]2026-01-01[/b] are eligible to claim [b]10,000 ZKM[/b] each—without revealing on-chain which eligible Ethereum address claimed.

Proofs are generated client-side in Rust using [b]Halo2-KZG (SHPLONK)[/b] (Axiom [tt]halo2-base[/tt] / [tt]halo2-ecc[/tt] + [tt]snark-verifier[/tt]) and verified directly on-chain via BN254 pairing precompiles.

[size=13pt][b]Specifications & Tokenomics[/b][/size]
[list]
[li][b]Token Name / Symbol:[/b] ZKMist / ZKM (ERC-20 + ERC20Burnable)[/li]
[li][b]Network:[/b] Base Mainnet (Chain ID 8453)[/li]
[li][b]Max Supply:[/b] 10,000,000,000 ZKM (100% claimable via ZK proofs)[/li]
[li][b]Claim Amount:[/b] 10,000 ZKM per eligible address[/li]
[li][b]Claim Cap:[/b] 1,000,000 claims (first-come, first-served)[/li]
[li][b]Claim Deadline:[/b] 2027-01-01 00:00:00 UTC ([tt]1798761600[/tt])[/li]
[li][b]Premine / Dev Fund / VC:[/b] 0% (immutable minter = ZKMAirdrop)[/li]
[li][b]Admin / Owner / Pause / Upgrade:[/b] None — fully immutable[/li]
[li][b]On-Chain Claim Gas:[/b] ~361,000 execution gas (~404,000 total tx gas)[/li]
[/list]

[size=13pt][b]Deployed Base Mainnet Contracts[/b][/size]
[code]
ZKMAirdrop:    0x4c750652C84Ce52215c093Bd693f63DefDbAe14a
ZKMToken:      0xdd602129a871558d83c2517dc0e891db8f7efe0e
Halo2Verifier: 0x748a45244865a393f8b6300a3d1c7c15fb7b786c
Merkle Root:   0x00cf0fa589ba3f949eec2774dca17df0c00a99497b31d70b76767d4dba38c0ba
[/code]

[size=13pt][b]How the Zero-Knowledge Proof Works[/b][/size]
The Halo2 circuit proves in zero knowledge:
[list type=decimal]
[li]Knowledge of secp256k1 private key [tt]K < n[/tt] deriving Ethereum address [tt]keccak256(K·G)[12..32][/tt][/li]
[li]Membership of [tt]poseidon(address)[/tt] in the depth-26 eligibility Merkle tree[/li]
[li]Correct derivation of deterministic nullifier [tt]poseidon(K mod p_BN254, "ZKMist_V2_NULLIFIER")[/tt][/li]
[li]Binding of public inputs [tt][merkleRoot, nullifier, recipient, chain_id][/tt] (preventing front-running and cross-chain replay)[/li]
[/list]

[size=13pt][b]Trusted Setup & Independent Verification[/b][/size]
ZKMist uses the universal [b]PSE Perpetual Powers of Tau[/b] ceremony SRS ([tt]ppot_0080_23.ptau[/tt], beaconed with Ethereum beacon-chain slot 7,325,000 randao; pinned SHA-256 [tt]fbf3a497b2e2455f72647da0094389b49bd0726c44f28cbbff169ff9d254efed[/tt]). Anyone can verify byte-for-byte provenance against the public ceremony file using [tt]verify-srs-from-ptau[/tt] in the repo.

[size=13pt][b]How to Check Eligibility & Claim[/b][/size]
[code]
git clone https://github.com/ph4n70mr1ddl3r/zkmist.git
cd zkmist
cargo build --release -p zkmist-cli

./target/release/zkmist fetch
./target/release/zkmist check 0xYourEthereumAddress
./target/release/zkmist prove
./target/release/zkmist submit ~/.zkmist/proofs/zkmist_proof_<timestamp>.json
[/code]

[size=13pt][b]Security Notice[/b][/size]
[list]
[li][b]Unaudited software:[/b] Contracts and circuits have not had a formal external audit. Review the open-source code before use.[/li]
[li][b]NEVER paste your private key into any website.[/b] There is no web prover—only use the open-source CLI built from source (ideally offline / with an emptied eligible wallet).[/li]
[li][b]Privacy hygiene:[/b] Submit your claim from a fresh, unlinked Base address. Note that production proving runs on the universal k=23 SRS domain (~20+ GiB RAM recommended).[/li]
[/list]
```

---

## 4. Short Blurb (Farcaster / Discord / Telegram / HN)

```text
ZKMist ($ZKM) is live on Base mainnet (8453) — an immutable, zero-premine, Halo2-KZG anonymous airdrop for 64.1M Ethereum addresses (>= 0.004 ETH historical gas before 2026-01-01).

Prove ownership of an eligible Ethereum address locally via Rust CLI (secp256k1 + Keccak-256 + depth-26 Poseidon Merkle proof + PSE Powers-of-Tau SRS) and mint 10,000 ZKM to a fresh Base address without revealing your Ethereum wallet. 1M max claims (10B cap), no admin/owner/upgrade keys, deadline Jan 1, 2027.

Note: Unaudited & open-source—build from source, never paste keys into websites.
Repo: https://github.com/ph4n70mr1ddl3r/zkmist
ZKMAirdrop: 0x4c750652C84Ce52215c093Bd693f63DefDbAe14a
```
