// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {ZKMToken} from "../src/ZKMToken.sol";
import {ZKMAirdrop} from "../src/ZKMAirdrop.sol";
import {MockHalo2Verifier} from "./TestUtils.sol";

/// @title ZKM V2 Fuzz Tests
/// @notice Property-based tests for V2 contracts.
///         Run with: forge test --match-contract ZKMV2Fuzz -vvv
contract ZKMV2FuzzTest is Test {
    ZKMToken public token;
    ZKMAirdrop public airdrop;
    MockHalo2Verifier public verifier;

    address constant MINTER = address(0x1);
    bytes32 constant MERKLE_ROOT = 0x00cf0fa589ba3f949eec2774dca17df0c00a99497b31d70b76767d4dba38c0ba;

    function setUp() public {
        verifier = new MockHalo2Verifier();
        token = new ZKMToken(MINTER);
        airdrop = new ZKMAirdrop(address(token), address(verifier), MERKLE_ROOT);
    }

    // ── Token fuzz tests ─────────────────────────────────────────────────

    /// @dev Minting then burning should not exceed max supply
    function testFuzz_mint_burn_supply(uint256 amount) public {
        vm.assume(amount > 0 && amount <= 10_000_000_000e18);

        vm.prank(MINTER);
        token.mint(address(this), amount);
        assertEq(token.totalSupply(), amount);

        uint256 burnAmount = amount / 2;
        token.burn(burnAmount);
        assertEq(token.totalSupply(), amount - burnAmount);
    }

    /// @dev Minting to different addresses should sum correctly
    function testFuzz_mint_multiple(address to, uint256 amount) public {
        vm.assume(to != address(0));
        vm.assume(amount > 0 && amount <= 5_000_000_000e18);

        uint256 supplyBefore = token.totalSupply();

        vm.prank(MINTER);
        token.mint(to, amount);

        assertEq(token.totalSupply(), supplyBefore + amount);
        assertEq(token.balanceOf(to), amount);
    }

    /// @dev Transfer preserves total supply
    function testFuzz_transfer_preserves_supply(address to, uint256 amount, uint256 transferAmount) public {
        vm.assume(to != address(0) && to != address(this));
        vm.assume(amount > 0 && amount <= 10_000_000_000e18);
        vm.assume(transferAmount <= amount);

        vm.prank(MINTER);
        token.mint(address(this), amount);

        uint256 supplyBefore = token.totalSupply();
        token.transfer(to, transferAmount);

        assertEq(token.totalSupply(), supplyBefore);
        assertEq(token.balanceOf(address(this)), amount - transferAmount);
        assertEq(token.balanceOf(to), transferAmount);
    }

    /// @dev Non-minter cannot mint
    function testFuzz_non_minter_cannot_mint(address caller, address to, uint256 amount) public {
        vm.assume(caller != MINTER);
        vm.assume(to != address(0));
        vm.assume(amount > 0 && amount <= 10_000_000_000e18);

        vm.prank(caller);
        vm.expectRevert("Only airdrop contract");
        token.mint(to, amount);
    }

    /// @dev Minting to zero address always reverts
    function testFuzz_mint_to_zero_rejected(uint256 amount) public {
        vm.assume(amount > 0 && amount <= 10_000_000_000e18);

        vm.prank(MINTER);
        vm.expectRevert("Mint to zero address");
        token.mint(address(0), amount);
    }

    // ── Airdrop fuzz tests ───────────────────────────────────────────────

    /// @dev Claim window status tracks block.timestamp and totalClaims consistently
    function testFuzz_claim_window_consistency(uint256 timestamp, uint256 simulatedClaims) public {
        simulatedClaims = bound(simulatedClaims, 0, airdrop.MAX_CLAIMS() + 10);
        // Warp across pre- and post-deadline timestamps (avoid overflow near u256::MAX).
        timestamp = bound(timestamp, 1_700_000_000, 1_900_000_000);

        vm.warp(timestamp);
        vm.store(address(airdrop), bytes32(uint256(0)), bytes32(simulatedClaims));

        bool expectedOpen = timestamp < airdrop.CLAIM_DEADLINE() && simulatedClaims < airdrop.MAX_CLAIMS();
        assertEq(airdrop.isClaimWindowOpen(), expectedOpen);

        uint256 expectedRemaining = simulatedClaims >= airdrop.MAX_CLAIMS() ? 0 : airdrop.MAX_CLAIMS() - simulatedClaims;
        assertEq(airdrop.claimsRemaining(), expectedRemaining);
    }

    /// @dev Nullifiers >= BN254 scalar field order F_Q are always rejected
    function testFuzz_out_of_field_nullifier_rejected(uint256 rawNullifier, address recipient) public {
        vm.assume(recipient != address(0));
        uint256 fQ = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
        uint256 outOfField = bound(rawNullifier, fQ, type(uint256).max);
        bytes memory fakeProof = new bytes(1376);

        vm.expectRevert("Nullifier out of field");
        airdrop.claim(fakeProof, bytes32(outOfField), recipient);
    }

    /// @dev Zero recipient always rejected (checked before proof length)
    function testFuzz_zero_recipient_rejected(bytes32 nullifier, uint16 proofLen) public {
        // Isolate the recipient check: the new zero-nullifier guard fires first
        // otherwise (and would surface "Invalid nullifier" instead).
        vm.assume(nullifier != bytes32(0));
        vm.assume(uint256(nullifier) < 21888242871839275222246405745257275088548364400416034343698204186575808495617);
        bytes memory fakeProof = new bytes(proofLen);

        vm.expectRevert("Recipient cannot be zero");
        airdrop.claim(fakeProof, nullifier, address(0));
    }

    /// @dev Any non-zero nullifier should report unclaimed initially
    function testFuzz_initial_nullifier_unclaimed(bytes32 nullifier) public {
        assertFalse(airdrop.isClaimed(nullifier));
    }

    receive() external payable {}
}
