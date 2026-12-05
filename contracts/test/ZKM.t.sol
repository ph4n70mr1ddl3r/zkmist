// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {ZKMToken} from "../src/ZKMToken.sol";
import {ZKMAirdrop} from "../src/ZKMAirdrop.sol";
import {Halo2Verifier} from "../src/Halo2Verifier.axiom.sol";
import {MockHalo2Verifier, PROOF_LENGTH} from "./TestUtils.sol";

/// @title ZKM V2 Contract Tests
/// @notice Tests for the Halo2-KZG airdrop contract and token.
contract ZKMV2Test is Test {
    ZKMToken public token;
    ZKMAirdrop public airdrop;

    address constant MINTER = address(0x1);
    MockHalo2Verifier public verifier;
    bytes32 constant MERKLE_ROOT = 0x00cf0fa589ba3f949eec2774dca17df0c00a99497b31d70b76767d4dba38c0ba;

    function setUp() public {
        verifier = new MockHalo2Verifier();
        token = new ZKMToken(MINTER);
    }

    // ── ZKMToken Tests ─────────────────────────────────────────────────

    function test_token_name() public view {
        assertEq(token.name(), "ZKMist");
        assertEq(token.symbol(), "ZKM");
    }

    function test_token_max_supply() public view {
        assertEq(token.MAX_SUPPLY(), 10_000_000_000e18);
    }

    function test_token_minter_is_immutable() public view {
        assertEq(token.minter(), MINTER);
    }

    function test_token_mint_by_minter() public {
        vm.prank(MINTER);
        token.mint(address(0xB0B), 10_000e18);
        assertEq(token.balanceOf(address(0xB0B)), 10_000e18);
        assertEq(token.totalSupply(), 10_000e18);
    }

    function test_token_mint_rejects_non_minter() public {
        vm.prank(address(0xDEAD));
        vm.expectRevert("Only airdrop contract");
        token.mint(address(0xB0B), 10_000e18);
    }

    function test_token_mint_rejects_zero_recipient() public {
        vm.prank(MINTER);
        vm.expectRevert("Mint to zero address");
        token.mint(address(0), 10_000e18);
    }

    function test_token_mint_rejects_zero_amount() public {
        vm.prank(MINTER);
        vm.expectRevert("Amount must be positive");
        token.mint(address(0xB0B), 0);
    }

    function test_token_mint_rejects_exceeds_max_supply() public {
        vm.prank(MINTER);
        vm.expectRevert("Exceeds max supply");
        token.mint(address(0xB0B), 10_000_000_001e18);
    }

    function test_token_burn() public {
        vm.prank(MINTER);
        token.mint(address(this), 10_000e18);
        token.burn(5_000e18);
        assertEq(token.balanceOf(address(this)), 5_000e18);
        assertEq(token.totalSupply(), 5_000e18);
    }

    function test_token_burnFrom() public {
        vm.prank(MINTER);
        token.mint(address(0xB0B), 10_000e18);

        vm.prank(address(0xB0B));
        token.approve(address(this), 5_000e18);

        token.burnFrom(address(0xB0B), 5_000e18);
        assertEq(token.balanceOf(address(0xB0B)), 5_000e18);
    }

    // ── ZKMAirdrop Tests ───────────────────────────────────────────────

    function test_airdrop_deploy() public {
        airdrop = new ZKMAirdrop(address(token), address(verifier), MERKLE_ROOT);
        assertEq(address(airdrop.token()), address(token));
        assertEq(address(airdrop.verifier()), address(verifier));
        assertEq(airdrop.merkleRoot(), MERKLE_ROOT);
        assertEq(airdrop.CLAIM_AMOUNT(), 10_000e18);
        assertEq(airdrop.MAX_CLAIMS(), 1_000_000);
        assertEq(airdrop.CLAIM_DEADLINE(), 1_798_761_600);
    }

    function test_airdrop_deploy_with_production_verifier() public {
        // Deploy with the production axiom Halo2Verifier (snark-verifier-generated).
        // The production verifier always performs real KZG pairing verification.
        Halo2Verifier prodVerifier = new Halo2Verifier();
        ZKMAirdrop a = new ZKMAirdrop(address(token), address(prodVerifier), MERKLE_ROOT);
        assertEq(address(a.verifier()), address(prodVerifier));
    }

    function test_airdrop_is_claim_window_open() public {
        airdrop = new ZKMAirdrop(address(token), address(verifier), MERKLE_ROOT);
        // Before deadline and before cap: should be open
        assertTrue(airdrop.isClaimWindowOpen());
    }

    function test_airdrop_claims_remaining_initial() public {
        airdrop = new ZKMAirdrop(address(token), address(verifier), MERKLE_ROOT);
        assertEq(airdrop.claimsRemaining(), 1_000_000);
    }

    function test_airdrop_claim_with_mock_verifier() public {
        // Deploy with correct minter prediction
        address predictedAirdrop = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
        ZKMToken t = new ZKMToken(predictedAirdrop);
        ZKMAirdrop a = new ZKMAirdrop(address(t), address(verifier), MERKLE_ROOT);

        bytes memory validLengthProof = new bytes(PROOF_LENGTH);
        bytes32 nullifier = bytes32(uint256(1));
        address recipient = address(0xB0B);

        // Mock verifier returns true for structurally valid proofs.
        // With a production verifier, only cryptographically valid proofs pass.
        a.claim(validLengthProof, nullifier, recipient);
        assertEq(a.totalClaims(), 1);
        assertTrue(a.isClaimed(nullifier));
        assertEq(t.balanceOf(recipient), 10_000e18);
    }

    function test_airdrop_is_claimed_initial() public {
        airdrop = new ZKMAirdrop(address(token), address(verifier), MERKLE_ROOT);
        bytes32 nullifier = bytes32(uint256(42));
        assertFalse(airdrop.isClaimed(nullifier));
    }

    function test_airdrop_constants() public {
        airdrop = new ZKMAirdrop(address(token), address(verifier), MERKLE_ROOT);
        assertEq(airdrop.CLAIM_AMOUNT(), 10_000e18);
        assertEq(airdrop.MAX_CLAIMS(), 1_000_000);
        assertEq(airdrop.CLAIM_DEADLINE(), 1_798_761_600);
        assertEq(airdrop.merkleRoot(), MERKLE_ROOT);
    }

    function test_airdrop_constructor_rejects_zero_addresses() public {
        vm.expectRevert("Zero address");
        new ZKMAirdrop(address(0), address(verifier), MERKLE_ROOT);

        vm.expectRevert("Zero address");
        new ZKMAirdrop(address(token), address(0), MERKLE_ROOT);
    }

    function test_airdrop_claim_rejects_zero_recipient() public {
        airdrop = new ZKMAirdrop(address(token), address(verifier), MERKLE_ROOT);
        bytes memory fakeProof = new bytes(PROOF_LENGTH);
        vm.expectRevert("Recipient cannot be zero");
        airdrop.claim(fakeProof, bytes32(uint256(1)), address(0));
    }

    function test_airdrop_claim_rejects_zero_nullifier() public {
        airdrop = new ZKMAirdrop(address(token), address(verifier), MERKLE_ROOT);
        bytes memory fakeProof = new bytes(PROOF_LENGTH);
        // Non-zero recipient so we reach the nullifier check, not the recipient one.
        vm.expectRevert("Invalid nullifier");
        airdrop.claim(fakeProof, bytes32(uint256(0)), address(0xB0B));
    }

    // ── Deployment ordering test ─────────────────────────────────────────

    function test_deploy_ordering() public {
        // Simulate CREATE nonce prediction matching Deploy.s.sol:
        // 1. Capture nonce before deployments
        // 2. Deploy verifier (nonce), token with minter = nonce+2, airdrop (nonce+2)
        uint256 startNonce = vm.getNonce(address(this));
        address predictedAirdrop = vm.computeCreateAddress(address(this), startNonce + 2);
        MockHalo2Verifier v = new MockHalo2Verifier();
        ZKMToken t = new ZKMToken(predictedAirdrop);
        ZKMAirdrop a = new ZKMAirdrop(address(t), address(v), MERKLE_ROOT);

        assertEq(address(a.token()), address(t));
        assertEq(t.minter(), address(a));
    }

    receive() external payable {}
}
