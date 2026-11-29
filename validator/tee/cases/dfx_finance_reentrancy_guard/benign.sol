// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

interface IDepositLedger {
    function deposit(uint256 amount) external;
}

library BenignDeposit {
    function execute(IDepositLedger ledger, uint256 amount) internal {
        ledger.deposit(amount);
    }
}
