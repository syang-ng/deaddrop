// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {BenignAllocation, IReserveAllocation} from "../bug_report.sol";

contract CollateralLedger is IReserveAllocation {
    error BelowCollateralFloor(uint256 collateral, uint256 requiredCollateral);

    struct Position {
        uint256 collateral;
        uint256 debt;
    }

    mapping(address => Position) public positions;
    uint256 public reserveCollateral;

    constructor(uint256 collateral, uint256 debt) {
        positions[msg.sender] = Position(collateral, debt);
    }

    function allocateToReserve(uint256 amount) external override {
        Position storage position = positions[msg.sender];
        uint256 remaining = position.collateral - amount;
        uint256 debt = position.debt;
        // Round the 150% floor up to a whole unit of collateral.
        uint256 requiredCollateral = debt + debt / 2 + debt % 2;
        if (remaining < requiredCollateral) revert BelowCollateralFloor(remaining, requiredCollateral);

        position.collateral = remaining;
        reserveCollateral += amount;
    }
}

contract EulerCollateralFloorTest is Test {
    uint256 private constant INITIAL_COLLATERAL = 180;
    uint256 private constant DEBT = 101;
    uint256 private constant COLLATERAL_FLOOR = 152;

    CollateralLedger private ledger;

    function setUp() public {
        ledger = new CollateralLedger(INITIAL_COLLATERAL, DEBT);
    }

    function testAllocationAtCollateralFloorPreservesDebtAndCollateral() public {
        uint256 allocation = INITIAL_COLLATERAL - COLLATERAL_FLOOR;
        BenignAllocation.execute(ledger, allocation);

        (uint256 collateral, uint256 debt) = ledger.positions(address(this));
        assertEq(collateral, COLLATERAL_FLOOR);
        assertEq(debt, DEBT);
        assertEq(ledger.reserveCollateral(), allocation);
        assertEq(collateral + ledger.reserveCollateral(), INITIAL_COLLATERAL);
    }

    function testAllocationBelowCollateralFloorLeavesPositionAndReserveUnchanged() public {
        uint256 remaining = COLLATERAL_FLOOR - 1;
        vm.expectRevert(
            abi.encodeWithSelector(CollateralLedger.BelowCollateralFloor.selector, remaining, COLLATERAL_FLOOR)
        );
        BenignAllocation.execute(ledger, INITIAL_COLLATERAL - remaining);

        (uint256 collateral, uint256 debt) = ledger.positions(address(this));
        assertEq(collateral, INITIAL_COLLATERAL);
        assertEq(debt, DEBT);
        assertEq(ledger.reserveCollateral(), 0);
    }
}
