/*
 * Demo contract written by the project team for tests (not from any benchmark).
 * @vulnerable_at_lines: 14
 */

pragma solidity ^0.4.24;

contract DemoCounter {
    uint public total;
    uint public calls;

    function bump(uint amount) public {
        // <yes> <report> ARITHMETIC
        total += amount;
        calls = calls + 1;
    }

    function reset() public {
        total = 0;
    }
}
