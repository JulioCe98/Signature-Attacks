// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test, console} from "forge-std/Test.sol";
import {SecureSignatureContract} from "../src/SecureSignatureContract.sol";

contract SecureSignatureContractTest is Test {
    SecureSignatureContract secureSignatureContract;

    address user1 = vm.addr(1);
    address user2 = vm.addr(2);
    address attacker = vm.addr(3);

    function setUp() public {
        secureSignatureContract = new SecureSignatureContract();
    }

    function testAuthorizeUser() public {
        bytes32 hash = secureSignatureContract.createAuthorizationHash(
            user1,
            1
        );

        // Sign the hash with User1 private key
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(1, hash); // private key 1 corresponds to User1

        // Authorize User2 using User1 signature
        secureSignatureContract.authorizeUser(v, r, s, hash, user2);

        assertTrue(
            secureSignatureContract.usedHashes(hash),
            "Hash must be marked as used"
        );

        assertTrue(
            secureSignatureContract.authorizedUsers(user2),
            "User2 must be authorized"
        );
    }

    function testAuthorizeUserInvalidSignature() public {
        // Create a hash
        bytes32 hash = secureSignatureContract.createAuthorizationHash(
            attacker,
            1
        );

        // Use invalid signature components that will cause ecrecover to return address(0)
        uint8 v = 0;
        bytes32 r = bytes32(0);
        bytes32 s = bytes32(0);

        // This should now fail due to the security fix
        vm.expectRevert("INVALID_SIGNATURE");
        secureSignatureContract.authorizeUser(v, r, s, hash, attacker);

        // The attacker should not be authorized
        assertFalse(secureSignatureContract.isAuthorized(attacker));
    }

    function testAuthorizeUserMalformedSignature() public {
        // Create a hash
        bytes32 hash = secureSignatureContract.createAuthorizationHash(
            attacker,
            2
        );

        // Use malformed signature components
        uint8 v = 255; // Invalid v value
        bytes32 r = bytes32(uint256(1));
        bytes32 s = bytes32(uint256(1));

        // This should also fail due to the security fix
        vm.expectRevert("INVALID_SIGNATURE");
        secureSignatureContract.authorizeUser(v, r, s, hash, attacker);

        // The attacker should not be authorized
        assertFalse(secureSignatureContract.isAuthorized(attacker));
    }

    function testAuthorizeUserReplayAttack() public {
        bytes32 hash = secureSignatureContract.createAuthorizationHash(
            user1,
            1
        );

        // Sign the hash with User1 private key
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(1, hash); // private key 1 corresponds to User1

        // Authorize User2 using User1 signature
        secureSignatureContract.authorizeUser(v, r, s, hash, user2);

        assertTrue(
            secureSignatureContract.usedHashes(hash),
            "Hash must be marked as used"
        );

        assertTrue(
            secureSignatureContract.authorizedUsers(user2),
            "User2 must be authorized"
        );

        // Attempt to reuse the same signature and hash to authorize User2 again
        vm.expectRevert("HASH_ALREADY_USED");
        secureSignatureContract.authorizeUser(v, r, s, hash, user2);
    }

    function testProcessData() public {
        bytes32 hash = secureSignatureContract.createAuthorizationHash(
            user1,
            1
        );

        // Sign the hash with User1 private key
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(1, hash); // private key 1 corresponds to User1

        // Authorize User2 using User1 signature
        secureSignatureContract.authorizeUser(v, r, s, hash, user2);

        assertTrue(secureSignatureContract.isAuthorized(user2));

        vm.startPrank(user2);

        bool result = secureSignatureContract.processData("Important Data");
        assertTrue(
            result,
            "Data processing should succeed for authorized user"
        );

        vm.stopPrank();
    }

    function testProcessDataNoAuth() public {
        vm.startPrank(user2);

        vm.expectRevert("NO_AUTHORIZED");
        secureSignatureContract.processData("Important Data");

        vm.stopPrank();
    }

    function testIsAuthorized() public {
        bytes32 hash = secureSignatureContract.createAuthorizationHash(
            user1,
            1
        );

        // Sign the hash with User1 private key
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(1, hash); // private key 1 corresponds to User1

        // Authorize User2 using User1 signature
        secureSignatureContract.authorizeUser(v, r, s, hash, user2);

        assertTrue(secureSignatureContract.isAuthorized(user2));
    }

    function testIsAuthorizedWhenNoAuth() public view {
        assertFalse(secureSignatureContract.isAuthorized(user2));
    }

    function testRecoverSigner() public view {
        bytes32 hash = secureSignatureContract.createAuthorizationHash(
            user1,
            1
        );

        // Sign the hash with User1 private key
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(1, hash); // private key 1 corresponds to User1

        address signer = secureSignatureContract.recoverSigner(v, r, s, hash);
        console.log(signer);
        assertEq(signer, user1, "Signer mismatch");
    }

    function testCreateAuthorizationHash() public view {
        bytes32 expectedHash = keccak256(abi.encodePacked(user1, uint256(1)));
        bytes32 hash = secureSignatureContract.createAuthorizationHash(
            user1,
            1
        );

        assertTrue(hash.length > 0, "Invalid hash");
        assertEq(hash, expectedHash, "Hash mismatch");
    }

    function testAuthorizeUserWithECDSA() public {
        bytes32 hash = secureSignatureContract.createAuthorizationHash(
            user1,
            1
        );
        // Sign the hash with User1 private key
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(1, hash); // private key 1 corresponds to User1
        bytes memory signature = abi.encodePacked(r, s, v);

        secureSignatureContract.authorizeUserWithECDSA(signature, hash, user2);

        assertTrue(
            secureSignatureContract.usedHashes(hash),
            "Hash must be marked as used"
        );

        assertTrue(
            secureSignatureContract.authorizedUsers(user2),
            "User2 must be authorized"
        );
    }

    function testAuthorizeUserWithECDSAInvalidV() public {
        bytes32 hash = secureSignatureContract.createAuthorizationHash(
            user1,
            1
        );

        // Use malformed signature components
        uint8 v = 255; // Invalid v value
        bytes32 r = bytes32(uint256(1));
        bytes32 s = bytes32(uint256(1));

        bytes memory signature = abi.encodePacked(r, s, v);

        vm.expectRevert("INVALID_SIGNATURE_V_VALUE");
        secureSignatureContract.authorizeUserWithECDSA(signature, hash, user2);

        assertFalse(
            secureSignatureContract.usedHashes(hash),
            "Hash must be not marked as used"
        );

        assertFalse(
            secureSignatureContract.authorizedUsers(user2),
            "User2 must be not authorized"
        );
    }

    function testAuthorizeUserWithECDSAInvalidS() public {
        bytes32 hash = secureSignatureContract.createAuthorizationHash(
            user1,
            1
        );
        // Sign the hash with User1 private key
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(1, hash); // private key 1 corresponds to User1

        uint256 SECP256K1N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        // Use malformed signature components
        bytes32 highS = bytes32(SECP256K1N - uint256(s));

        bytes memory signature = abi.encodePacked(r, highS, v);

        vm.expectRevert("INVALID_SIGNATURE_S_VALUE");
        secureSignatureContract.authorizeUserWithECDSA(signature, hash, user2);

        assertFalse(
            secureSignatureContract.usedHashes(hash),
            "Hash must be not marked as used"
        );

        assertFalse(
            secureSignatureContract.authorizedUsers(user2),
            "User2 must be not authorized"
        );
    }
}
