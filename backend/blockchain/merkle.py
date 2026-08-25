"""Merkle Tree implementation for tamper-proof audit trail."""
import hashlib
from typing import Optional


def sha256(data: str) -> str:
    """Compute SHA-256 hash."""
    return hashlib.sha256(data.encode()).hexdigest()


class MerkleTree:
    """Merkle tree for batch verification of events."""

    def __init__(self, leaves: list[str]):
        self.leaves = [sha256(leaf) for leaf in leaves]
        self.tree = self._build_tree(self.leaves)
        self.root = self.tree[0] if self.tree else ""

    def _build_tree(self, leaves: list[str]) -> list[str]:
        """Build the Merkle tree from leaf hashes."""
        if not leaves:
            return []

        tree = list(leaves)
        level_start = 0
        level_size = len(leaves)

        while level_size > 1:
            for i in range(0, level_size, 2):
                left = tree[level_start + i]
                right = tree[level_start + i + 1] if i + 1 < level_size else left
                parent = sha256(left + right)
                tree.append(parent)
            level_start += level_size
            level_size = (level_size + 1) // 2

        return tree

    def get_root(self) -> str:
        """Get the Merkle root hash."""
        return self.root

    def get_proof(self, index: int) -> list[dict]:
        """Get Merkle proof for a leaf at given index."""
        if index >= len(self.leaves):
            return []

        proof = []
        level_start = 0
        level_size = len(self.leaves)
        current_index = index

        while level_size > 1:
            pair_index = current_index + 1 if current_index % 2 == 0 else current_index - 1
            if pair_index < level_size:
                proof.append({
                    "hash": tree[level_start + pair_index],
                    "position": "right" if current_index % 2 == 0 else "left"
                })
            level_start += level_size
            level_size = (level_size + 1) // 2
            current_index = current_index // 2

        return proof

    @staticmethod
    def verify_proof(leaf_hash: str, proof: list[dict], root: str) -> bool:
        """Verify a Merkle proof."""
        current = leaf_hash
        for step in proof:
            if step["position"] == "right":
                current = sha256(current + step["hash"])
            else:
                current = sha256(step["hash"] + current)
        return current == root
