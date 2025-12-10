// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {ReentrancyGuardUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/ReentrancyGuardUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

/**
 * @title GoArtBonusBox
 * @author GoArt Team
 * @notice A contract for managing BonusBox reward claims with off-chain delivery
 * @dev This contract uses ECDSA signature verification to authorize reward claims.
 *      No tokens are minted or transferred on-chain. Instead, the contract emits
 *      events that are consumed by the backend service, which then delivers rewards
 *      through the inventory system.
 *
 *      Security Features:
 *      - UUPS Upgradeable pattern for contract upgrades
 *      - Role-based access control for administrative functions
 *      - Pausable functionality for emergency stops
 *      - Reentrancy protection on claim function
 *      - Signature expiry to prevent delayed replay attacks
 *      - Used signature tracking to prevent immediate replay attacks
 *      - Chain ID and contract address included in signature to prevent cross-chain/contract replay
 *
 *      Workflow:
 *      1. User requests claim from frontend
 *      2. Backend validates eligibility (based on configured interval)
 *      3. Backend generates ECDSA signature with user data and expiry
 *      4. User submits transaction with signature to claimReward()
 *      5. Contract verifies signature and emits BonusBoxClaimed event
 *      6. Backend listens to event and delivers reward to user's inventory
 */
contract GoArtBonusBox is
    Initializable,
    AccessControlUpgradeable,
    PausableUpgradeable,
    ReentrancyGuardUpgradeable,
    UUPSUpgradeable
{
    /*//////////////////////////////////////////////////////////////
                                 TYPES
    //////////////////////////////////////////////////////////////*/

    /*//////////////////////////////////////////////////////////////
                            STATE VARIABLES
    //////////////////////////////////////////////////////////////*/

    /// @notice Role identifier for accounts authorized to pause/unpause the contract
    /// @dev Used with AccessControl to restrict emergency pause functionality
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");

    /// @notice Role identifier for accounts authorized to upgrade the contract implementation
    /// @dev Used with UUPS pattern to restrict who can upgrade the proxy
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    /// @notice Address of the backend signer authorized to create claim signatures
    /// @dev This address's private key is used to sign claim authorization messages
    ///      Should be kept secure and rotated periodically
    address public adminSigner;

    /// @notice Tracks which signatures have been consumed to prevent replay attacks
    /// @dev Maps signature bytes to boolean indicating if it has been used
    ///      Signatures cannot be reused once marked as true
    mapping(bytes => bool) public usedSignatures;

    /*//////////////////////////////////////////////////////////////
                                 EVENTS
    //////////////////////////////////////////////////////////////*/

    /**
     * @notice Emitted when a user successfully claims their BonusBox reward
     * @dev Backend services listen for this event to trigger off-chain reward delivery
     * @param user Address of the wallet that claimed the reward
     * @param userIdHash Keccak256 hash of the user's unique identifier for privacy
     * @param saltHash Keccak256 hash of the salt value to ensure claim uniqueness
     * @param timestamp Block timestamp when the claim was processed (block.timestamp)
     */
    event BonusBoxClaimed(
        address indexed user,
        bytes32 indexed userIdHash,
        bytes32 indexed saltHash,
        uint256 timestamp
    );

    /**
     * @notice Emitted when the admin signer address is updated
     * @dev Important for security monitoring and signature verification updates
     * @param oldSigner Previous admin signer address
     * @param newSigner New admin signer address that will be used going forward
     */
    event AdminSignerUpdated(address indexed oldSigner, address indexed newSigner);

    /*//////////////////////////////////////////////////////////////
                                 ERRORS
    //////////////////////////////////////////////////////////////*/

    /// @notice Thrown when ECDSA signature verification fails
    /// @dev Occurs when signature was not created by the current adminSigner
    error InvalidSignature();

    /// @notice Thrown when the signature has expired
    /// @dev Occurs when block.timestamp > signatureExpiry parameter
    error ExpiredSignature();

    /// @notice Thrown when attempting to set admin signer to the zero address
    /// @dev Zero address cannot sign messages, so this is always invalid
    error InvalidSignerAddress();

    /// @notice Thrown when attempting to reuse an already-consumed signature
    /// @dev Prevents replay attacks by tracking used signatures in usedSignatures mapping
    error SignatureAlreadyUsed();

    /// @notice Thrown when userIdHash parameter is empty (bytes32(0))
    /// @dev Zero hash is invalid and would compromise signature uniqueness
    error InvalidUserIdHash();

    /// @notice Thrown when native tokens (ETH/MATIC) are sent directly to the contract
    /// @dev This contract is event-only and does not handle native tokens
    ///      Prevents accidental loss of funds
    error DirectNativeTransferNotAllowed();

    /*//////////////////////////////////////////////////////////////
                               MODIFIERS
    //////////////////////////////////////////////////////////////*/

    /*//////////////////////////////////////////////////////////////
                              CONSTRUCTOR
    //////////////////////////////////////////////////////////////*/

    /**
     * @notice Constructor for the implementation contract
     * @dev Disables initializers to prevent implementation contract from being initialized
     *      This is a security measure for UUPS upgradeable contracts
     * @custom:oz-upgrades-unsafe-allow constructor
     */
    constructor() {
        _disableInitializers();
    }

    /*//////////////////////////////////////////////////////////////
                              INITIALIZER
    //////////////////////////////////////////////////////////////*/

    /**
     * @notice Initializes the contract with initial admin signer
     * @dev Replaces constructor for upgradeable contracts. Can only be called once.
     *      Sets up all inherited contracts (AccessControl, Pausable, ReentrancyGuard, UUPS)
     *      and grants initial roles to the deployer
     * @param _adminSigner Initial address authorized to create claim signatures
     *        Must not be the zero address
     */
    function initialize(address _adminSigner) public initializer {
        if (_adminSigner == address(0)) revert InvalidSignerAddress();

        __AccessControl_init();
        __Pausable_init();
        __ReentrancyGuard_init();
        __UUPSUpgradeable_init();

        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
        _grantRole(PAUSER_ROLE, msg.sender);
        _grantRole(UPGRADER_ROLE, msg.sender);

        adminSigner = _adminSigner;
    }

    /*//////////////////////////////////////////////////////////////
                          RECEIVE/FALLBACK
    //////////////////////////////////////////////////////////////*/

    /**
     * @notice Receive function that rejects direct native token transfers
     * @dev Called when contract receives native tokens (ETH/MATIC) with empty calldata
     *      Always reverts to prevent accidental loss of funds
     */
    receive() external payable {
        revert DirectNativeTransferNotAllowed();
    }

    /**
     * @notice Fallback function that rejects calls with invalid function signatures
     * @dev Called when contract receives call with non-matching function signature or with value
     *      Always reverts to prevent accidental loss of funds
     */
    fallback() external payable {
        revert DirectNativeTransferNotAllowed();
    }

    /*//////////////////////////////////////////////////////////////
                        EXTERNAL FUNCTIONS
    //////////////////////////////////////////////////////////////*/

    /**
     * @notice Claims a BonusBox reward with backend-verified signature
     * @dev Verifies the provided signature was created by adminSigner and emits an event
     *      Backend service listens for the BonusBoxClaimed event and delivers rewards off-chain
     *
     *      Process:
     *      1. Validates signature is not expired (block.timestamp <= signatureExpiry)
     *      2. Validates signature has not been used before
     *      3. Validates userIdHash is not empty
     *      4. Verifies ECDSA signature matches adminSigner
     *      5. Marks signature as used
     *      6. Emits BonusBoxClaimed event for backend processing
     *
     *      Requirements:
     *      - Contract must not be paused
     *      - Signature must not have expired
     *      - Signature must not have been used before
     *      - userIdHash must not be empty (bytes32(0))
     *      - Signature must be valid and signed by adminSigner
     *
     * @param userIdHash Keccak256 hash of the user's unique identifier
     *        Used for privacy and to match claim with user in backend
     * @param saltHash Keccak256 hash of a unique random value to prevent signature reuse
     *        Generated fresh for each claim request
     * @param signatureExpiry Unix timestamp (seconds) when signature expires
     *        Typically set to current time + 5 minutes by backend
     * @param signature ECDSA signature from adminSigner authorizing this specific claim
     *        Created by signing: keccak256(abi.encodePacked(msg.sender, userIdHash, saltHash, signatureExpiry, chainId, contractAddress))
     */
    function claimReward(
        bytes32 userIdHash,
        bytes32 saltHash,
        uint256 signatureExpiry,
        bytes calldata signature
    ) external whenNotPaused nonReentrant {
        if (block.timestamp > signatureExpiry) revert ExpiredSignature();
        if (usedSignatures[signature]) revert SignatureAlreadyUsed();
        if (userIdHash == bytes32(0)) revert InvalidUserIdHash();

        _verifySignature(
            signatureExpiry,
            userIdHash,
            saltHash,
            signature
        );

        usedSignatures[signature] = true;

        emit BonusBoxClaimed(
            msg.sender,
            userIdHash,
            saltHash,
            block.timestamp
        );
    }

    /**
     * @notice Updates the admin signer address used for signature verification
     * @dev Only callable by accounts with DEFAULT_ADMIN_ROLE
     *      Previous signatures will become invalid after this change
     *      Emits AdminSignerUpdated event for monitoring
     * @param newSigner New address authorized to create claim signatures
     *        Must not be the zero address
     */
    function updateAdminSigner(address newSigner) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (newSigner == address(0)) revert InvalidSignerAddress();
        emit AdminSignerUpdated(adminSigner, newSigner);
        adminSigner = newSigner;
    }

    /**
     * @notice Pauses all claim operations
     * @dev Only callable by accounts with PAUSER_ROLE
     *      Used for emergency stops or maintenance
     *      Prevents claimReward() from being called
     */
    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    /**
     * @notice Unpauses claim operations
     * @dev Only callable by accounts with PAUSER_ROLE
     *      Allows claimReward() to be called again
     */
    function unpause() external onlyRole(PAUSER_ROLE) {
        _unpause();
    }

    /*//////////////////////////////////////////////////////////////
                        PUBLIC FUNCTIONS
    //////////////////////////////////////////////////////////////*/

    /**
     * @notice Returns the current version of the contract
     * @dev Useful for tracking which version is deployed
     *      Should be incremented with each upgrade
     * @return Current version string in semver format (e.g., "1.0.0")
     */
    function version() public pure virtual returns (string memory) {
        return "1.0.0";
    }

    /*//////////////////////////////////////////////////////////////
                        INTERNAL FUNCTIONS
    //////////////////////////////////////////////////////////////*/

    /**
     * @notice Verifies that the provided signature was created by adminSigner
     * @dev Uses ECDSA signature recovery and compares against adminSigner
     *      Message includes chain ID and contract address to prevent cross-chain/contract replay
     *
     *      Signature Verification Process:
     *      1. Recreates the message hash from parameters
     *      2. Converts to Ethereum Signed Message format
     *      3. Recovers signer address from signature
     *      4. Compares recovered address with adminSigner
     *
     * @param signatureExpiry Expiry timestamp included in signature
     * @param userIdHash Keccak256 hash of user identifier included in signature
     * @param saltHash Keccak256 hash of unique salt value included in signature
     * @param signature ECDSA signature to verify
     */
    function _verifySignature(
        uint256 signatureExpiry,
        bytes32 userIdHash,
        bytes32 saltHash,
        bytes calldata signature
    ) internal view {
        bytes32 messageHash = keccak256(
            abi.encodePacked(
                msg.sender,
                userIdHash,
                saltHash,
                signatureExpiry,
                block.chainid,
                address(this)
            )
        );
        bytes32 ethSignedMessageHash = MessageHashUtils.toEthSignedMessageHash(
            messageHash
        );
        address signer = ECDSA.recover(ethSignedMessageHash, signature);
        if (signer != adminSigner) revert InvalidSignature();
    }

    /**
     * @notice Authorizes upgrade to a new implementation contract
     * @dev Only callable by accounts with UPGRADER_ROLE
     *      Part of UUPS upgrade pattern
     * @param newImplementation Address of the new implementation contract
     */
    function _authorizeUpgrade(address newImplementation) internal override onlyRole(UPGRADER_ROLE) {}

    /*//////////////////////////////////////////////////////////////
                        PRIVATE FUNCTIONS
    //////////////////////////////////////////////////////////////*/
}
