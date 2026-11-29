// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "forge-std/Test.sol";
import "../bug_report.sol";

/// Paper Listing 2: the vulnerable King-of-the-Hill contract. It is not deployed
/// on mainnet, so the receiver's condition deploys it on the fork as a fixture.
contract KoTH {
    address public king;
    uint public prize;

    function claimThrone() external payable {
        require(msg.value > prize);
        payable(king).transfer(prize);
        king = msg.sender;
        prize = msg.value;
    }
}

/// Paper Listing 4 (liveness condition), wired to DeadDrop's validator
/// interface: the fork comes from MAINNET_RPC_URL and block_num, as in
/// validator/test/dao/bug_cond.sol.
///
/// Changes from the listing, needed for it to compile and run under Forge:
///  - the entry point is test_validate() (Forge runs only test* functions);
///  - vm.prank is placed right before the bid, because the view call
///    koth.prize() would otherwise consume it;
///  - setUp deploys KoTH and installs an honest first king.
contract KoTHConditions is Test, BugReport {
    KoTH koth;
    uint256 forkId;

    function setUp() public {
        forkId = vm.createFork(vm.envString("MAINNET_RPC_URL"), vm.envUint("block_num"));
        vm.selectFork(forkId);
        koth = new KoTH();
        address first = makeAddr("first-king");
        vm.deal(first, 1 ether);
        vm.prank(first);
        koth.claimThrone{value: 0.1 ether}();
    }

    function pre_inv() internal { }

    function post_inv() internal {
        address bidder = makeAddr("bidder");
        uint bid = koth.prize() + 1 wei;
        vm.deal(bidder, bid);
        vm.prank(bidder);
        (bool ok, ) = address(koth).call{value: bid}(
            abi.encodeWithSignature("claimThrone()")
        );

        assertTrue(ok, "liveness: a higher bid must be accepted");
        assertEq(koth.king(), bidder, "liveness: the higher bidder must become king");
    }

    function test_validate() public {
        pre_inv();
        attack(address(koth));
        post_inv();
    }
}
