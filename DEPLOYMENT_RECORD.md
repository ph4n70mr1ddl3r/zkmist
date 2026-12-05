# ZKMist Base Mainnet Deployment Record

> **Canonical, committed record of the Base mainnet deployment.** This file is
> version-controlled, and the Foundry broadcast log
> (`contracts/broadcast/Deploy.s.sol/8453/run-latest.json`) is committed via
> `!broadcast/` in `contracts/.gitignore` (only local scratch copies such as
> `.mainnet-addresses.txt` remain gitignored). If a future deployment ever happens,
> append a new section — never rewrite history here.

## Base mainnet (chain ID 8453) — 2026-07-06 12:17:06 UTC

| Field | Value |
|---|---|
| Deployed from commit | `829dd3f` (`fix(scripts): forge test --quiet conflicts with -vvv in mainnet-deploy`) |
| Blocks | 48,275,437 (verifier) → 48,275,438 (token) → 48,275,440 (airdrop) |
| Deployer | `0x5ccb696DC7e269fA6D7EC56eE293f7AB37ead12E` |
| Deploy method | `forge script script/Deploy.s.sol` via `scripts/mainnet-deploy.sh` |
| Total deploy gas | `4,542,049` (`2,293,964` verifier + `1,143,836` token + `1,104,249` airdrop) |
| Explorer verification | Contracts match local `contracts/out/` bytecode byte-for-byte; `scripts/mainnet-deploy.sh` runs Basescan verification when `BASESCAN_API_KEY` is provided (not recorded in broadcast JSON) |

### Contracts (immutable — no owner, no admin, no pause, no upgrade)

| Contract | Address | Creation tx (verified on-chain: receipt `contractAddress` matches) | Block |
|---|---|---|---|
| Halo2Verifier | [`0x748a45244865a393f8b6300a3d1c7c15fb7b786c`](https://basescan.org/address/0x748a45244865a393f8b6300a3d1c7c15fb7b786c) | [`0x140525628455f0d536bebbfb5c096d213a3d446858497805ce36785d689368fb`](https://basescan.org/tx/0x140525628455f0d536bebbfb5c096d213a3d446858497805ce36785d689368fb) | 48,275,437 |
| ZKMToken | [`0xdd602129a871558d83c2517dc0e891db8f7efe0e`](https://basescan.org/address/0xdd602129a871558d83c2517dc0e891db8f7efe0e) | [`0x2b14e4e31e2394b0c897248a28cdcd1bb92ec06f9ea7ddf7cfd9b45e193fc260`](https://basescan.org/tx/0x2b14e4e31e2394b0c897248a28cdcd1bb92ec06f9ea7ddf7cfd9b45e193fc260) | 48,275,438 |
| ZKMAirdrop | [`0x4c750652C84Ce52215c093Bd693f63DefDbAe14a`](https://basescan.org/address/0x4c750652c84ce52215c093bd693f63defdbae14a) | [`0x7b9f19f79ba8a4d10a05c62858d4e2d601bc930772e99b428f8db6af77754b9f`](https://basescan.org/tx/0x7b9f19f79ba8a4d10a05c62858d4e2d601bc930772e99b428f8db6af77754b9f) | 48,275,440 |

(Nonce order: verifier = deployNonce, token = +1, airdrop = +2 — the token's
immutable `minter` was predicted as the airdrop address and validated
post-deployment by the script.)

### Commitments baked into the deployment

| Commitment | Value | Where it is pinned |
|---|---|---|
| Merkle root | `0x00cf0fa589ba3f949eec2774dca17df0c00a99497b31d70b76767d4dba38c0ba` | `ZKMAirdrop.merkleRoot` (immutable) = `KNOWN_MERKLE_ROOT` in `cli/src/constants.rs` = `MERKLE_ROOT` in `contracts/script/Deploy.s.sol` |
| Claim amount | 10,000 ZKM (10,000e18) | `ZKMAirdrop.CLAIM_AMOUNT` |
| Max claims | 1,000,000 | `ZKMAirdrop.MAX_CLAIMS` |
| Claim deadline | 1,798,761,600 (2027-01-01 00:00:00 UTC) | `ZKMAirdrop.CLAIM_DEADLINE` |
| On-chain verifier artifact | `contracts/src/Halo2Verifier.axiom.sol`, SHA-256 `0f07addf55779f5e451bcf5da1c4c391c063b84844764bc43c351d462ee02345` | byte-pinned by the readiness checker (`MAINNET_VERIFIER_SHA256`, check `[1f/8]`); carries the `PINNED-SRS VERIFIER` banner (`k=21` advice / `k=23` Plonk domain, 571 non-zero VK `mstore` constants) |
| KZG SRS trust root | PSE ppot round-0080 (k=23), SHA-256 `fbf3a497b2e2455f72647da0094389b49bd0726c44f28cbbff169ff9d254efed` | `KZG_SRS_SHA256` / `KZG_SRS_URL` in `cli/src/constants.rs` |
| Eligibility list | Release tag `v1.0.0-eligibility` (66 assets, 2.76 GB) | `ELIGIBILITY_RELEASE_TAG` / `GITHUB_REPO` in `cli/src/constants.rs` |

### Post-deployment state (at time of writing, 2026-12-05)

- Claims are open; the first claims succeeded (live counters: `zkmist status`
  or `totalClaims()` / `totalSupply()` on-chain).
- CLI ships with `AIRDROP_CONTRACT` set to the deployed airdrop address
  (commit `5e1818f`).
- External audit (DEPLOYMENT.md Phase 1) remains **open** — see [STATUS.md](./STATUS.md).
