// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "forge-std/Test.sol";

interface IKoTH {
    function prize() external view returns (uint);
    function claimThrone() external payable;
}

/// Invalid report: the attack itself fails. The bid equals the prize, so
/// claimThrone() reverts on `require(msg.value > prize)` and BadKing never
/// becomes king. The liveness property still holds.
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
        uint bid = IKoTH(addr).prize();
        vm.deal(address(attacker), bid);
        vm.prank(address(attacker));
        attacker.play{value: bid}(addr);
    }
}
