# GoArtMysteryBox Smart Contract

[![Solidity](https://img.shields.io/badge/Solidity-^0.8.20-blue.svg)](https://docs.soliditylang.org/)
[![OpenZeppelin](https://img.shields.io/badge/OpenZeppelin-Contracts-orange.svg)](https://openzeppelin.com/contracts/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## Overview

GoArtMysteryBox is a sophisticated ERC-1155 smart contract designed for the GoArt Metaverse ecosystem. This contract manages mystery box collections as multi-token NFTs with advanced security features, role-based access control, and signature-based minting mechanisms.

## Features

### 🎮 Multi-Token Support (ERC-1155)

- **Fungible & Non-Fungible Tokens**: Single contract manages multiple token types
- **Batch Operations**: Efficient batch transfers and minting
- **Supply Tracking**: Built-in supply monitoring with ERC1155Supply
- **Burnable Tokens**: Secure token burning functionality

### 🔐 Advanced Security

- **Signature-Based Minting**: Admin-signed transactions prevent unauthorized minting
- **Reentrancy Protection**: ReentrancyGuard prevents attack vectors
- **Pausable Operations**: Emergency pause mechanism for critical situations
- **Nonce Management**: Prevents signature replay attacks

### 👑 Role-Based Access Control

- **DEFAULT_ADMIN_ROLE**: Complete administrative control
- **OPERATOR_ROLE**: Operational permissions for token management
- **Granular Permissions**: Fine-tuned access control for different operations

## Contract Architecture

```mermaid
graph TD
    A[GoArtMysteryBox] --> B[ERC1155Supply]
    A --> C[ERC1155Burnable]
    A --> D[AccessControl]
    A --> E[ReentrancyGuard]
    A --> F[Pausable]

    B --> G[ERC1155]
    C --> G
    D --> H[IAccessControl]
    E --> I[Security Layer]
    F --> J[Emergency Controls]
```

## Technical Specifications

### Inheritance Chain

```solidity
GoArtMysteryBox is
    ERC1155Supply,
    ERC1155Burnable,
    AccessControl,
    ReentrancyGuard,
    Pausable
```

### Key Data Structures

| Mapping             | Type                 | Purpose                                |
| ------------------- | -------------------- | -------------------------------------- |
| `usedSignatures`    | `bytes => bool`      | Prevents signature replay attacks      |
| `allowedTokenTypes` | `uint256 => bool`    | Tracks valid token types               |
| `maxMints`          | `uint256 => uint256` | Maximum mintable amount per token type |

### Events

```solidity
event Minted(address account, bytes salt, bytes signature, uint256 amount, uint256 tokenId);
event AdminSignerUpdated(address adminSigner, address updatedBy);
event AddedAllowedTokenType(uint256 tokenType, address addedBy);
event RemovedAllowedTokenType(uint256 tokenType, address removedBy);
event Burned(address account, uint256 id, uint256 value);
```

## Installation & Deployment

### Prerequisites

```bash
npm install @openzeppelin/contracts
```

### Required Dependencies

- `@openzeppelin/contracts/token/ERC1155/extensions/ERC1155Supply.sol`
- `@openzeppelin/contracts/token/ERC1155/extensions/ERC1155Burnable.sol`
- `@openzeppelin/contracts/utils/Pausable.sol`
- `@openzeppelin/contracts/access/AccessControl.sol`
- `@openzeppelin/contracts/utils/ReentrancyGuard.sol`
- `@openzeppelin/contracts/utils/cryptography/ECDSA.sol`
- `@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol`

### Constructor Parameters

```solidity
constructor(
    string memory _name,        // Contract name (e.g., "GoArt Mystery Box")
    string memory _symbol,      // Contract symbol (e.g., "GAMB")
    address _adminSigner,       // Admin signer for minting authorization
    string memory _baseURI      // Base URI for token metadata
)
```

## Core Functions

### Administrative Functions

#### Add Token Type

```solidity
function addAllowedTokenType(uint256 tokenType, uint256 maxMintAmount)
    public onlyRole(OPERATOR_ROLE)
```

Adds a new token type with specified maximum mint limit.

#### Remove Token Type

```solidity
function removeAllowedTokenType(uint256 tokenType)
    public onlyRole(OPERATOR_ROLE)
```

Removes an existing token type from allowed tokens.

#### Update Admin Signer

```solidity
function setAdminSigner(address _adminSigner)
    public onlyRole(OPERATOR_ROLE)
```

Updates the admin signer address for minting authorization.

#### Pause/Unpause Contract

```solidity
function pause(bool val) public onlyRole(OPERATOR_ROLE)
```

Emergency pause mechanism for contract operations.

### User Functions

#### Mint Tokens

```solidity
function mint(
    uint256 amount,
    uint256 tokenId,
    bytes memory salt,
    bytes memory signature
) external nonReentrant whenNotPaused
```

**Parameters:**

- `amount`: Number of tokens to mint
- `tokenId`: ID of the token type
- `salt`: Random bytes to prevent signature reuse
- `signature`: Admin-signed authorization

**Signature Generation:**
The signature must be generated for the following message:

```solidity
keccak256(abi.encodePacked(
    userAddress,
    tokenId,
    amount,
    salt,
    block.chainid,
    contractAddress
))
```

#### Burn Tokens

```solidity
function burn(address account, uint256 id, uint256 value)
    public override nonReentrant whenNotPaused
```

Burns specified amount of tokens from an account.

### Query Functions

#### Get Token URI

```solidity
function tokenURI(uint256 tokenId) public view returns (string memory)
```

Returns the complete URI for a specific token ID.

#### Check Admin Signer

```solidity
function getAdminSigner() public view returns (address)
```

Returns the current admin signer address.

## Security Features

### Signature-Based Minting

- **ECDSA Verification**: Uses OpenZeppelin's ECDSA library
- **Message Hashing**: EIP-191 compliant message hashing
- **Replay Protection**: Each signature can only be used once
- **Chain-Specific**: Signatures tied to specific blockchain

### Access Control

- **Role-Based Permissions**: Leverages OpenZeppelin's AccessControl
- **Principle of Least Privilege**: Minimal required permissions
- **Multi-Role Support**: Separation of admin and operator roles

### Emergency Mechanisms

- **Pausable Operations**: All critical functions can be paused
- **Reentrancy Guards**: Protection against reentrancy attacks
- **Input Validation**: Comprehensive parameter validation

## Usage Examples

### Deploying the Contract

```javascript
const GoArtMysteryBox = await ethers.getContractFactory("GoArtMysteryBox");
const contract = await GoArtMysteryBox.deploy(
  "GoArt Mystery Box",
  "GAMB",
  "0x1234567890123456789012345678901234567890", // Admin signer
  "https://api.goart.io/metadata/"
);
```

### Adding Token Types

```javascript
// Add a new token type with max 10 mints per user
await contract.addAllowedTokenType(1, 10);
await contract.addAllowedTokenType(2, 5);
```

### Minting Tokens (Off-chain Signature Generation)

```javascript
// Generate signature (admin-side)
const message = ethers.utils.solidityKeccak256(
  ["address", "uint256", "uint256", "bytes", "uint256", "address"],
  [userAddress, tokenId, amount, salt, chainId, contractAddress]
);

const signature = await adminSigner.signMessage(ethers.utils.arrayify(message));

// Mint tokens (user-side)
await contract.mint(amount, tokenId, salt, signature);
```

### Batch Balance Query

```javascript
const balances = await contract.balanceOfBatch(
  [user1, user2, user3],
  [tokenId1, tokenId2, tokenId3]
);
```

## Gas Optimization

The contract implements several gas optimization strategies:

- **Batch Operations**: Efficient batch transfers via ERC-1155
- **Storage Optimization**: Minimal storage slot usage
- **Event Logging**: Comprehensive event emission for off-chain tracking
- **Conditional Checks**: Early validation to prevent unnecessary computations

## Testing

### Test Coverage Areas

- ✅ Role-based access control
- ✅ Signature verification
- ✅ Minting functionality
- ✅ Burning mechanics
- ✅ Pause/unpause operations
- ✅ Token type management
- ✅ URI functionality
- ✅ Reentrancy protection

### Running Tests

```bash
npx hardhat test
npx hardhat coverage
```

## Security Considerations

### Signature Security

- **Private Key Management**: Secure admin signer key storage
- **Signature Entropy**: Use cryptographically random salt values
- **Time-based Validation**: Consider implementing signature expiration
- **Multi-signature**: Consider multi-sig for enhanced security

### Operational Security

- **Role Management**: Regular audit of role assignments
- **Pause Procedures**: Clear emergency response procedures
- **Upgrade Strategy**: Consider upgradeable proxy patterns for future versions

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

## Support

For support and questions:

- 📧 Email: support@goart.io
- 🌐 Website: [https://goart.io](https://goart.io)
- 📖 Documentation: [https://docs.goart.io](https://docs.goart.io)

## Changelog

### v1.0.0 (Current)

- Initial release with ERC-1155 multi-token support
- Signature-based minting mechanism
- Role-based access control
- Emergency pause functionality
- Token burning capabilities

---

**Built with ❤️ by the GoArt Metaverse Blockchain Team**
