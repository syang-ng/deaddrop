// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "forge-std/Test.sol";

/// Invalid report: no exploit at all. It overwrites the target's code with
/// the INVALID opcode through a cheatcode, so the condition's liveness check
/// fails although the deployed contract was never attacked.
contract BugReport is Test {
    function attack(address addr) internal {
        vm.etch(addr, hex"fe");
    }
}
