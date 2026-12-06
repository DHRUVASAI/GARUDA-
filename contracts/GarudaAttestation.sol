// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title GarudaAttestation
 * @notice On-chain RFC 6962 Merkle root attestation registry for GARUDA v10 Zenith SOC.
 *         Stores tamper-evident incident ledger checkpoints anchored by authorized sensors.
 */
contract GarudaAttestation {
    struct AnchorRecord {
        bytes32 merkleRoot;
        uint256 incidentCount;
        uint64 anchoredAt;
        address sensor;
        string networkLabel;
    }

    address public owner;
    mapping(address => bool) public authorizedSensors;
    mapping(bytes32 => AnchorRecord) public anchors;
    bytes32[] public anchorHistory;

    event SensorAuthorizationChanged(address indexed sensor, bool authorized);
    event RootAnchored(
        bytes32 indexed merkleRoot,
        uint256 incidentCount,
        uint64 anchoredAt,
        address indexed sensor,
        string networkLabel
    );

    error Unauthorized();
    error InvalidMerkleRoot();
    error RootAlreadyAnchored();

    modifier onlyOwner() {
        if (msg.sender != owner) revert Unauthorized();
        _;
    }

    modifier onlyAuthorizedSensor() {
        if (msg.sender != owner && !authorizedSensors[msg.sender]) revert Unauthorized();
        _;
    }

    constructor() {
        owner = msg.sender;
        authorizedSensors[msg.sender] = true;
    }

    function setSensorAuthorization(address sensor, bool authorized) external onlyOwner {
        authorizedSensors[sensor] = authorized;
        emit SensorAuthorizationChanged(sensor, authorized);
    }

    function anchorRoot(
        bytes32 merkleRoot,
        uint256 incidentCount,
        string calldata networkLabel
    ) external onlyAuthorizedSensor {
        if (merkleRoot == bytes32(0)) revert InvalidMerkleRoot();
        if (anchors[merkleRoot].anchoredAt != 0) revert RootAlreadyAnchored();

        uint64 ts = uint64(block.timestamp);
        anchors[merkleRoot] = AnchorRecord({
            merkleRoot: merkleRoot,
            incidentCount: incidentCount,
            anchoredAt: ts,
            sensor: msg.sender,
            networkLabel: networkLabel
        });
        anchorHistory.push(merkleRoot);

        emit RootAnchored(merkleRoot, incidentCount, ts, msg.sender, networkLabel);
    }

    function verifyRoot(bytes32 merkleRoot)
        external
        view
        returns (
            bool exists,
            uint256 incidentCount,
            uint64 anchoredAt,
            address sensor,
            string memory networkLabel
        )
    {
        AnchorRecord storage rec = anchors[merkleRoot];
        if (rec.anchoredAt == 0) {
            return (false, 0, 0, address(0), "");
        }
        return (true, rec.incidentCount, rec.anchoredAt, rec.sensor, rec.networkLabel);
    }

    function totalAnchors() external view returns (uint256) {
        return anchorHistory.length;
    }
}
