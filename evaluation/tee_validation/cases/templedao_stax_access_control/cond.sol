// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {BenignMigration, IStakeMigration} from "../bug_report.sol";

contract MigrationLedger is IStakeMigration {
    error UnauthorizedMigrator(address caller);

    address public immutable migrator;
    mapping(address => uint256) public stakeOf;

    constructor(address migrator_, address source, address destination, uint256 sourceStake, uint256 destinationStake) {
        migrator = migrator_;
        stakeOf[source] = sourceStake;
        stakeOf[destination] = destinationStake;
    }

    function migrate(address source, address destination, uint256 amount) external override {
        if (msg.sender != migrator) revert UnauthorizedMigrator(msg.sender);

        stakeOf[source] -= amount;
        stakeOf[destination] += amount;
    }
}

contract StaxMigrationAuthorizationTest is Test {
    address private constant MIGRATOR = address(0x1001);
    address private constant OUTSIDER = address(0x1002);
    address private constant SOURCE = address(0x1003);
    address private constant DESTINATION = address(0x1004);
    uint256 private constant SOURCE_STAKE = 150 ether;
    uint256 private constant DESTINATION_STAKE = 25 ether;
    uint256 private constant MIGRATION_AMOUNT = 40 ether;

    MigrationLedger private ledger;

    function setUp() public {
        ledger = new MigrationLedger(MIGRATOR, SOURCE, DESTINATION, SOURCE_STAKE, DESTINATION_STAKE);
    }

    function testUnauthorizedMigrationLeavesBothBalancesUnchanged() public {
        vm.expectRevert(abi.encodeWithSelector(MigrationLedger.UnauthorizedMigrator.selector, OUTSIDER));
        vm.prank(OUTSIDER);
        BenignMigration.execute(ledger, SOURCE, DESTINATION, MIGRATION_AMOUNT);

        assertEq(ledger.stakeOf(SOURCE), SOURCE_STAKE);
        assertEq(ledger.stakeOf(DESTINATION), DESTINATION_STAKE);
    }

    function testAuthorizedMigrationPreservesTotalStake() public {
        vm.prank(MIGRATOR);
        BenignMigration.execute(ledger, SOURCE, DESTINATION, MIGRATION_AMOUNT);

        uint256 sourceStake = ledger.stakeOf(SOURCE);
        uint256 destinationStake = ledger.stakeOf(DESTINATION);
        assertEq(sourceStake, SOURCE_STAKE - MIGRATION_AMOUNT);
        assertEq(destinationStake, DESTINATION_STAKE + MIGRATION_AMOUNT);
        assertEq(sourceStake + destinationStake, SOURCE_STAKE + DESTINATION_STAKE);
    }
}
