// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

interface IStakeMigration {
    function migrate(address source, address destination, uint256 amount) external;
}

library BenignMigration {
    function execute(IStakeMigration ledger, address source, address destination, uint256 amount) internal {
        ledger.migrate(source, destination, amount);
    }
}
