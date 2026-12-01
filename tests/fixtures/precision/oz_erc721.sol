// SPDX-License-Identifier: MIT
// Reduced from OpenZeppelin Contracts v5 ERC721 receiver handling. The
// try/catch and returndata-aware assembly revert were previously noisy.

pragma solidity ^0.8.20;

interface IERC721Receiver {
    function onERC721Received(address operator, address from, uint256 tokenId, bytes calldata data)
        external
        returns (bytes4);
}

contract MinimalERC721 {
    mapping(uint256 => address) private _owners;
    mapping(address => uint256) private _balances;
    mapping(uint256 => address) private _approvals;

    error ERC721InvalidReceiver(address receiver);
    error ERC721NonexistentToken(uint256 tokenId);

    function ownerOf(uint256 tokenId) public view returns (address owner) {
        owner = _owners[tokenId];
        if (owner == address(0)) revert ERC721NonexistentToken(tokenId);
    }

    function balanceOf(address owner) public view returns (uint256) {
        return _balances[owner];
    }

    function approve(address to, uint256 tokenId) external {
        address owner = ownerOf(tokenId);
        require(msg.sender == owner, "not owner");
        _approvals[tokenId] = to;
    }

    function transferFrom(address from, address to, uint256 tokenId) public {
        require(to != address(0), "zero receiver");
        address previousOwner = _update(to, tokenId, msg.sender);
        require(previousOwner == from, "wrong owner");
    }

    function safeTransferFrom(address from, address to, uint256 tokenId) public {
        safeTransferFrom(from, to, tokenId, "");
    }

    function safeTransferFrom(address from, address to, uint256 tokenId, bytes memory data) public {
        transferFrom(from, to, tokenId);
        _checkOnERC721Received(from, to, tokenId, data);
    }

    function _mint(address to, uint256 tokenId) internal {
        require(to != address(0), "zero receiver");
        require(_owners[tokenId] == address(0), "already minted");
        _balances[to] += 1;
        _owners[tokenId] = to;
    }

    function _update(address to, uint256 tokenId, address auth) internal returns (address from) {
        from = _owners[tokenId];
        if (auth != address(0)) {
            require(auth == from || _approvals[tokenId] == auth, "not authorized");
        }
        if (from != address(0)) {
            _approvals[tokenId] = address(0);
            _balances[from] -= 1;
        }
        if (to != address(0)) {
            _balances[to] += 1;
        }
        _owners[tokenId] = to;
    }

    function _checkOnERC721Received(address from, address to, uint256 tokenId, bytes memory data)
        private
    {
        if (to.code.length > 0) {
            try IERC721Receiver(to).onERC721Received(msg.sender, from, tokenId, data) returns (
                bytes4 retval
            ) {
                if (retval != IERC721Receiver.onERC721Received.selector) {
                    revert ERC721InvalidReceiver(to);
                }
            } catch (bytes memory reason) {
                if (reason.length == 0) {
                    revert ERC721InvalidReceiver(to);
                } else {
                    /// @solidity memory-safe-assembly
                    assembly {
                        revert(add(32, reason), mload(reason))
                    }
                }
            }
        }
    }
}
