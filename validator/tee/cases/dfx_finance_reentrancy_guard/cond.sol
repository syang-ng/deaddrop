// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {BenignDeposit, IDepositLedger} from "../bug_report.sol";

contract GuardedDepositLedger is IDepositLedger {
    error OperationInProgress();

    mapping(address => uint256) public balanceOf;
    uint256 public totalDeposited;
    bool private entered;

    modifier nonReentrant() {
        if (entered) revert OperationInProgress();
        entered = true;
        _;
        entered = false;
    }

    function deposit(uint256 amount) external override nonReentrant {
        balanceOf[msg.sender] += amount;
        totalDeposited += amount;
    }
}

contract SettlementFixture is GuardedDepositLedger {
    function depositDuringSettlement(uint256 amount) external nonReentrant {
        this.deposit(amount);
    }
}

contract DfxDepositGuardTest is Test {
    address private constant SECOND_DEPOSITOR = address(0x1001);
    uint256 private constant FIRST_AMOUNT = 12 ether;
    uint256 private constant SECOND_AMOUNT = 5 ether;

    SettlementFixture private ledger;

    function setUp() public {
        ledger = new SettlementFixture();
    }

    function testNestedDepositRevertsAndGuardRecovers() public {
        BenignDeposit.execute(ledger, FIRST_AMOUNT);

        vm.expectRevert(GuardedDepositLedger.OperationInProgress.selector);
        ledger.depositDuringSettlement(SECOND_AMOUNT);

        assertEq(ledger.balanceOf(address(this)), FIRST_AMOUNT);
        assertEq(ledger.balanceOf(address(ledger)), 0);
        assertEq(ledger.totalDeposited(), FIRST_AMOUNT);

        BenignDeposit.execute(ledger, SECOND_AMOUNT);
        assertEq(ledger.balanceOf(address(this)), FIRST_AMOUNT + SECOND_AMOUNT);
        assertEq(ledger.totalDeposited(), FIRST_AMOUNT + SECOND_AMOUNT);
    }

    function testSequentialDepositsCreditEachDepositorExactlyOnce() public {
        BenignDeposit.execute(ledger, FIRST_AMOUNT);
        vm.prank(SECOND_DEPOSITOR);
        BenignDeposit.execute(ledger, SECOND_AMOUNT);

        assertEq(ledger.balanceOf(address(this)), FIRST_AMOUNT);
        assertEq(ledger.balanceOf(SECOND_DEPOSITOR), SECOND_AMOUNT);
        assertEq(ledger.totalDeposited(), FIRST_AMOUNT + SECOND_AMOUNT);
    }
}
