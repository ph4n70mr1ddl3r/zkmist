// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @dev Production axiom SHPLONK proof byte length (k=23 domain / k=21 advice).
///      Mirrors `PROOF_LENGTH_EXPECTED` in `cli/src/constants.rs`;
///      the CLI `submit` gate accepts proofs in `[500, 4000]`. Mock-verifier
///      tests build fixtures of this size so they reflect the REAL proof shape
///      rather than the stale `5888`-byte pre-migration estimate (which the
///      real CLI gate would REJECT as > 4000). The mock requires calldata
///      >= 0x80 (4 instance words: [merkleRoot, nullifier, recipient, chain_id]).
uint256 constant PROOF_LENGTH = 1376;

/// @dev Mock Halo2 verifier for testing — mirrors the production axiom
///      `Halo2Verifier` (snark-verifier-generated) `fallback` interface.
///      The contract calls `staticcall(encode_calldata(instances, proof))` where
///      calldata = instances (32-byte big-endian each) ++ proof. This mock
///      accepts any structurally valid calldata (non-zero recipient at
///      instance[2] and non-zero chain_id at instance[3]) so airdrop-logic
///      tests run without real Halo2 proofs.
contract MockHalo2Verifier {
    fallback(bytes calldata data) external returns (bytes memory) {
        require(data.length >= 0x80, "bad calldata");
        // instance[2] = recipient at byte offset 0x40; instance[3] = chain_id at 0x60.
        uint256 recipient;
        uint256 chainId;
        assembly {
            recipient := calldataload(0x40)
            chainId := calldataload(0x60)
        }
        require(recipient != 0, "zero recipient");
        require(chainId != 0, "zero chain_id");
        return "";
    }
}
