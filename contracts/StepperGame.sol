// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// @title Ochain StepperGame
/// @notice Non-value-bearing on-chain infinite dice stepper demo for showcasing Ochain soft-block
///         latency and state persistence. Holds no funds and carries no economic value; its
///         in-contract pseudo-randomness is strictly for demo gameplay and must not be reused
///         for value-bearing or adversarial applications.
contract StepperGame {
    struct Player {
        uint64 steps;
        uint64 rolls;
        uint8 lastDice;
        bool exists;
        bytes32 name;
    }

    uint256 public constant MAX_BOARD = 16;

    mapping(address => Player) public players;
    address[] public allPlayers;
    address[MAX_BOARD] public topPlayers;
    uint8 public topCount;
    uint64 public totalRolls;
    uint64 public totalSteps;
    uint64 public recordSteps;
    address public recordHolder;

    event Rolled(
        address indexed player,
        uint8 dice,
        uint64 newSteps,
        uint64 playerRolls,
        uint64 recordSteps
    );
    event NameUpdated(address indexed player, bytes32 name);

    function roll()
        external
        returns (uint8 dice, uint64 newSteps, uint64 playerRolls, uint64 currentRecord)
    {
        return _roll(msg.sender, bytes32(0), false);
    }

    function rollWithName(bytes32 playerName)
        external
        returns (uint8 dice, uint64 newSteps, uint64 playerRolls, uint64 currentRecord)
    {
        return _roll(msg.sender, playerName, true);
    }

    function setName(bytes32 playerName) external {
        Player storage p = _ensurePlayer(msg.sender);
        _applyName(p, msg.sender, playerName);
    }

    function getSnapshot(address viewer)
        external
        view
        returns (
            uint64 viewerSteps,
            uint64 viewerRolls,
            uint8 viewerLastDice,
            bytes32 viewerName,
            uint64 globalRecordSteps,
            address globalRecordHolder,
            bytes32 globalRecordName,
            uint64 totalPlayersCount,
            uint64 globalTotalRolls,
            uint64 globalTotalSteps,
            uint8 boardLen,
            address[MAX_BOARD] memory boardAddrs,
            uint64[MAX_BOARD] memory boardSteps,
            uint64[MAX_BOARD] memory boardRolls,
            uint8[MAX_BOARD] memory boardLastDice,
            bytes32[MAX_BOARD] memory boardNames
        )
    {
        Player storage v = players[viewer];
        viewerSteps = v.steps;
        viewerRolls = v.rolls;
        viewerLastDice = v.lastDice;
        viewerName = v.name;

        globalRecordSteps = recordSteps;
        globalRecordHolder = recordHolder;
        if (globalRecordHolder != address(0)) {
            globalRecordName = players[globalRecordHolder].name;
        }

        totalPlayersCount = uint64(allPlayers.length);
        globalTotalRolls = totalRolls;
        globalTotalSteps = totalSteps;

        uint8 count = topCount;
        boardLen = count;
        for (uint256 i = 0; i < count; i++) {
            address addr = topPlayers[i];
            Player storage entry = players[addr];
            boardAddrs[i] = addr;
            boardSteps[i] = entry.steps;
            boardRolls[i] = entry.rolls;
            boardLastDice[i] = entry.lastDice;
            boardNames[i] = entry.name;
        }
    }

    function _ensurePlayer(address sender) internal returns (Player storage p) {
        p = players[sender];
        if (!p.exists) {
            p.exists = true;
            allPlayers.push(sender);
        }
    }

    function _applyName(Player storage p, address sender, bytes32 playerName) internal {
        p.name = playerName;
        emit NameUpdated(sender, playerName);
    }

    function _roll(address sender, bytes32 playerName, bool updateName)
        internal
        returns (uint8 dice, uint64 newSteps, uint64 playerRolls, uint64 currentRecord)
    {
        Player storage p = _ensurePlayer(sender);
        if (updateName) {
            _applyName(p, sender, playerName);
        }

        // Non-value-bearing demo RNG only: block-header entropy and gasleft() are predictable and
        // manipulable by block producers or callers. StepperGame holds no funds or economic value;
        // never copy this pseudo-randomness pattern into value-bearing contracts.
        uint256 prevBlock = block.number > 0 ? block.number - 1 : 0;
        uint256 seed = uint256(
            keccak256(
                abi.encodePacked(
                    block.prevrandao,
                    blockhash(prevBlock),
                    block.timestamp,
                    block.number,
                    sender,
                    p.rolls,
                    totalRolls,
                    gasleft()
                )
            )
        );
        dice = uint8((seed % 6) + 1);

        newSteps = p.steps + dice;
        playerRolls = p.rolls + 1;
        p.steps = newSteps;
        p.rolls = playerRolls;
        p.lastDice = dice;

        totalSteps += dice;
        totalRolls += 1;

        if (newSteps > recordSteps) {
            recordSteps = newSteps;
            recordHolder = sender;
        }
        currentRecord = recordSteps;

        _updateBoard(sender, newSteps);

        emit Rolled(sender, dice, newSteps, playerRolls, currentRecord);
    }

    function _updateBoard(address sender, uint64 newSteps) internal {
        uint8 count = topCount;
        uint256 idx = count;
        for (uint256 i = 0; i < count; i++) {
            if (topPlayers[i] == sender) {
                idx = i;
                break;
            }
        }

        if (idx == count) {
            if (count < MAX_BOARD) {
                topPlayers[count] = sender;
                topCount = count + 1;
            } else {
                address lastAddr = topPlayers[MAX_BOARD - 1];
                if (newSteps <= players[lastAddr].steps) {
                    return;
                }
                idx = MAX_BOARD - 1;
                topPlayers[idx] = sender;
            }
        }

        while (idx > 0) {
            address prevAddr = topPlayers[idx - 1];
            if (newSteps <= players[prevAddr].steps) {
                break;
            }
            topPlayers[idx] = prevAddr;
            topPlayers[idx - 1] = sender;
            idx -= 1;
        }
    }
}
