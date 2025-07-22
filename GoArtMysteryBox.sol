// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC1155/extensions/ERC1155Supply.sol";
import "@openzeppelin/contracts/token/ERC1155/extensions/ERC1155Burnable.sol";
import "@openzeppelin/contracts/utils/Pausable.sol";
import "@openzeppelin/contracts/utils/Strings.sol";
import "@openzeppelin/contracts/access/AccessControl.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

/**
 * @author GoArt Metaverse Blockchain Team
 * @title GoArtMysteryBox
 * @dev A contract for managing GoArt Mystery Box Collection of ERC1155 tokens.
 * GoArtMysteryBox is an ERC1155 token contract that allows minting, burning, pausing,
 * and transferring of tokens. It also implements the AccessControl and ReentrancyGuard
 * contracts for access control and protection against reentrancy attacks.
 */
contract GoArtMysteryBox is
    ERC1155Supply,
    ERC1155Burnable,
    AccessControl,
    ReentrancyGuard,
    Pausable
{
    // State variables
    string public name;
    string public symbol;
    address private adminSigner;
    bytes32 public constant OPERATOR_ROLE = keccak256("OPERATOR_ROLE");

    // Mappings
    mapping(bytes => bool) public usedSignatures;
    mapping(uint256 => bool) public allowedTokenTypes;
    // Max mintable amount for each token type for each user
    mapping(uint256 => uint256) public maxMints;

    // Events
    event Minted(
        address account,
        bytes salt,
        bytes signature,
        uint256 amount,
        uint256 tokenId
    );
    event AdminSignerUpdated(address adminSigner, address updatedBy);
    event AddedAllowedTokenType(uint256 tokenType, address addedBy);
    event RemovedAllowedTokenType(uint256 tokenType, address removedBy);
    event Burned(address account, uint256 id, uint256 value);

    /**
     * @notice Constructor
     * @param _name Name of the contract
     * @param _symbol Symbol of the contract
     * @param _adminSigner Admin signer for mint transactions
     * @param _baseURI Base URI for NFTs defined
     */
    constructor(
        string memory _name,
        string memory _symbol,
        address _adminSigner,
        string memory _baseURI
    ) ERC1155("{baseURI}/{id}.json") {
        name = _name;
        symbol = _symbol;
        adminSigner = _adminSigner;
        _setURI(_baseURI);
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
        _grantRole(OPERATOR_ROLE, msg.sender);
    }

    /**
     * @dev Sets the URI for all token types.
     * @param newUri The new URI.
     */
    function setTokenURI(string memory newUri) public onlyRole(OPERATOR_ROLE) {
        _setURI(newUri);
    }

    /**
     * @dev Adds a new token type to allowed tokens.
     * @param tokenType The new token type.
     * @param maxMintAmount Maximum amount that can be minted per user.
     */
    function addAllowedTokenType(
        uint256 tokenType,
        uint256 maxMintAmount
    ) public onlyRole(OPERATOR_ROLE) {
        allowedTokenTypes[tokenType] = true;
        maxMints[tokenType] = maxMintAmount;
        emit AddedAllowedTokenType(tokenType, msg.sender);
    }

    /**
     * @dev Removes an existing token type from allowed tokens.
     * @param tokenType The token type to remove.
     */
    function removeAllowedTokenType(
        uint256 tokenType
    ) public onlyRole(OPERATOR_ROLE) {
        delete allowedTokenTypes[tokenType];
        delete maxMints[tokenType];
        emit RemovedAllowedTokenType(tokenType, msg.sender);
    }

    /**
     * @dev Sets the address of the admin signer.
     * @param _adminSigner The address of the admin signer.
     */
    function setAdminSigner(
        address _adminSigner
    ) public onlyRole(OPERATOR_ROLE) {
        adminSigner = _adminSigner;
        emit AdminSignerUpdated(_adminSigner, msg.sender);
    }

    /**
     * @dev Returns the address of the admin signer.
     * @return The address of the admin signer.
     */
    function getAdminSigner() public view returns (address) {
        return adminSigner;
    }

    /**
     * @dev Returns token URI for the specified token ID.
     * @param tokenId Token id for which to return the URI.
     * @return The token URI string.
     */
    function tokenURI(uint256 tokenId) public view returns (string memory) {
        return
            bytes(uri(tokenId)).length > 0
                ? string(
                    abi.encodePacked(
                        uri(tokenId),
                        Strings.toString(tokenId),
                        ".json"
                    )
                )
                : "";
    }

    /**
     * @dev Pauses or unpauses the contract.
     * @param val True to pause, false to unpause.
     */
    function pause(bool val) public onlyRole(OPERATOR_ROLE) {
        if (val) {
            _pause();
            return;
        }
        _unpause();
    }

    /**
     * @dev Mints a specified amount of tokens for the caller.
     * @param amount The number of tokens to mint.
     * @param tokenId The ID of the token to mint.
     * @param salt Random bytes to prevent signature reuse.
     * @param signature The signature used to verify the minting request.
     */
    function mint(
        uint256 amount,
        uint256 tokenId,
        bytes memory salt,
        bytes memory signature
    ) external nonReentrant whenNotPaused {
        if (!allowedTokenTypes[tokenId]) revert("InvalidTokenType");
        if (amount > maxMints[tokenId]) revert("ExceedsMaxMintForTokenType");
        if (usedSignatures[signature]) revert("SignatureAlreadyUsed");

        bytes32 message = MessageHashUtils.toEthSignedMessageHash(
            keccak256(
                abi.encodePacked(
                    msg.sender,
                    tokenId,
                    amount,
                    salt,
                    block.chainid,
                    this
                )
            )
        );

        if (ECDSA.recover(message, signature) != adminSigner)
            revert("InvalidSignature");

        usedSignatures[signature] = true;
        _mint(msg.sender, tokenId, amount, "");
        emit Minted(msg.sender, salt, signature, amount, tokenId);
    }

    /**
     * @dev Burns a specified amount of tokens.
     * @param account The account whose tokens will be burned.
     * @param id The token id to burn.
     * @param value The number of tokens to burn.
     */
    function burn(
        address account,
        uint256 id,
        uint256 value
    ) public override(ERC1155Burnable) nonReentrant whenNotPaused {
        super.burn(account, id, value);
        emit Burned(account, id, value);
    }

    /**
     * @dev Updates token balance state when tokens are transferred.
     * This function is overriden from ERC1155 and ERC1155Supply.
     */
    function _update(
        address from,
        address to,
        uint256[] memory ids,
        uint256[] memory values
    ) internal override(ERC1155, ERC1155Supply) whenNotPaused {
        super._update(from, to, ids, values);
    }

    /**
     * @dev Returns whether the contract implements the specified interface.
     * @param interfaceId The interface identifier to check.
     * @return True if the contract implements the interface.
     */
    function supportsInterface(
        bytes4 interfaceId
    ) public view virtual override(ERC1155, AccessControl) returns (bool) {
        return super.supportsInterface(interfaceId);
    }
}
