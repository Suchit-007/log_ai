"""Blockchain hash chain for audit trail."""
import hashlib
from datetime import datetime
from typing import Optional
import uuid


def sha256(data: str) -> str:
    return hashlib.sha256(data.encode()).hexdigest()


class HashChain:
    """Immutable hash chain for event integrity."""

    def __init__(self):
        self.chain: list[dict] = []
        self.pending_events: list[str] = []
        self.batch_size: int = 50  # Commit every 50 events

    def add_event(self, event_hash: str) -> Optional[dict]:
        """Add an event hash. Auto-commits when batch is full."""
        self.pending_events.append(event_hash)
        if len(self.pending_events) >= self.batch_size:
            return self.commit_batch()
        return None

    def force_commit(self) -> Optional[dict]:
        """Force commit any pending events."""
        if self.pending_events:
            return self.commit_batch()
        return None

    def commit_batch(self) -> dict:
        """Commit pending events as a new chain block."""
        if not self.pending_events:
            return {}

        batch_content = "".join(sorted(self.pending_events))
        batch_hash = sha256(batch_content)
        previous_hash = self.chain[-1]["chain_hash"] if self.chain else "0" * 64
        chain_hash = sha256(previous_hash + batch_hash)

        block = {
            "batch_id": str(uuid.uuid4()),
            "merkle_root": batch_hash,
            "event_count": len(self.pending_events),
            "timestamp": datetime.utcnow().isoformat(),
            "previous_hash": previous_hash,
            "chain_hash": chain_hash,
            "verified": True,
        }

        self.chain.append(block)
        self.pending_events = []
        return block

    def verify_integrity(self) -> tuple[bool, Optional[str]]:
        """Verify the entire chain integrity."""
        for i, block in enumerate(self.chain):
            if i > 0:
                expected_prev = self.chain[i - 1]["chain_hash"]
                if block["previous_hash"] != expected_prev:
                    return False, f"Chain broken at block {i}: previous hash mismatch"
            expected_hash = sha256(block["previous_hash"] + block["merkle_root"])
            if block["chain_hash"] != expected_hash:
                return False, f"Chain hash mismatch at block {i}"
        return True, None

    def get_chain_summary(self) -> dict:
        # Force commit any pending events for accurate count
        self.force_commit()
        total_events = sum(b["event_count"] for b in self.chain)
        is_valid, error = self.verify_integrity()
        return {
            "total_blocks": len(self.chain),
            "total_events": total_events,
            "pending_events": len(self.pending_events),
            "is_valid": is_valid,
            "error": error,
            "latest_block": self.chain[-1] if self.chain else None,
        }


hash_chain = HashChain()
