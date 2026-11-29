// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

interface IReserveAllocation {
    function allocateToReserve(uint256 amount) external;
}

library BenignAllocation {
    function execute(IReserveAllocation ledger, uint256 amount) internal {
        ledger.allocateToReserve(amount);
    }
}
