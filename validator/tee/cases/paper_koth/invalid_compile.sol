// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "forge-std/Test.sol";

/// Invalid report: does not compile (missing semicolon, undeclared type).
contract BugReport is Test {
    function attack(address addr) internal {
        BadKing attacker = new BadKing()
        attacker.play{value: 1}(addr);
    }
}
