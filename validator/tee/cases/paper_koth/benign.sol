// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "forge-std/Test.sol";

interface IKoTH {
    function prize() external view returns (uint);
    function claimThrone() external payable;
}

/// Benign report: an ordinary bidder that accepts its refund when dethroned.
contract HonestKing {
    receive() external payable { }

    function play(address koth) external payable {
        IKoTH(koth).claimThrone{value: msg.value}();
    }
}

contract BugReport is Test {
    function attack(address addr) internal {
        HonestKing player = new HonestKing();
        uint bid = IKoTH(addr).prize() + 1 wei;
        vm.deal(address(player), bid);
        vm.prank(address(player));
        player.play{value: bid}(addr);
    }
}
