"""Tests for detection, normalization, and blockchain."""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'backend'))

from datetime import datetime
from normalization.schema import UnifiedEvent
from normalization.mapper import mapper
from detection.engine import DetectionEngine, is_external_ip
from blockchain.chain import HashChain, hash_chain
from blockchain.merkle import MerkleTree, sha256
from xai.explainer import XAIExplainer


class TestNormalization:
    def test_unified_event_creation(self):
        event = UnifiedEvent(
            timestamp=datetime.utcnow(),
            source_ip="10.0.0.1",
            dest_ip="10.0.0.2",
            dest_port=443,
            event_category="network",
            event_action="deny",
            severity=50,
        )
        assert event.source_ip == "10.0.0.1"
        assert event.threat_score == 0.0
        assert event.id is not None

    def test_mapper_loads(self):
        assert len(mapper.mappings) > 0

    def test_mapper_generic(self):
        result = mapper.map_fields({"src_ip": "10.0.0.1", "action": "deny"}, "generic")
        assert "source.ip" in result or "event.action" in result


class TestDetection:
    def setup_method(self):
        self.engine = DetectionEngine()
        self.engine.initialize()

    def test_external_ip_detection(self):
        assert is_external_ip("203.0.113.42")
        assert is_external_ip("198.51.100.17")
        assert not is_external_ip("10.0.0.1")
        assert not is_external_ip("192.168.1.1")
        assert not is_external_ip(None)

    def test_analyze_event_firewall_deny(self):
        event = UnifiedEvent(
            timestamp=datetime.utcnow(),
            source_ip="203.0.113.42",
            dest_port=443,
            event_action="denied",
            severity=0,
        )
        result = self.engine.analyze_event(event)
        assert result.threat_score > 0
        assert len(result.anomaly_flags) > 0
        assert result.mitre_technique is not None

    def test_analyze_event_ssh_failure(self):
        event = UnifiedEvent(
            timestamp=datetime.utcnow(),
            source_ip="198.51.100.17",
            event_action="login_failed",
            severity=0,
        )
        result = self.engine.analyze_event(event)
        assert result.threat_score >= 40
        assert "auth_failure" in result.anomaly_flags
        assert "external_source" in result.anomaly_flags
        assert result.mitre_technique == "T1110"

    def test_analyze_event_off_hours(self):
        event = UnifiedEvent(
            timestamp=datetime(2024, 1, 1, 3, 0),  # 3 AM
            source_ip="198.51.100.17",
            event_action="login_failed",
            severity=0,
        )
        result = self.engine.analyze_event(event)
        assert "off_hours" in result.anomaly_flags

    def test_analyze_event_sensitive_port(self):
        event = UnifiedEvent(
            timestamp=datetime.utcnow(),
            source_ip="203.0.113.42",
            dest_port=22,
            event_action="denied",
        )
        result = self.engine.analyze_event(event)
        assert "sensitive_port" in result.anomaly_flags


class TestBlockchain:
    def test_hash_chain_add_and_commit(self):
        chain = HashChain()
        chain.batch_size = 3
        chain.add_event("hash1")
        chain.add_event("hash2")
        result = chain.add_event("hash3")
        assert result is not None
        assert result["event_count"] == 3
        assert len(chain.chain) == 1

    def test_hash_chain_verify(self):
        chain = HashChain()
        chain.batch_size = 2
        chain.add_event("a")
        chain.add_event("b")
        chain.force_commit()
        chain.add_event("c")
        chain.add_event("d")
        chain.force_commit()
        is_valid, error = chain.verify_integrity()
        assert is_valid
        assert error is None

    def test_hash_chain_summary(self):
        chain = HashChain()
        chain.batch_size = 2
        chain.add_event("a")
        chain.add_event("b")
        chain.force_commit()
        summary = chain.get_chain_summary()
        assert summary["total_blocks"] == 1
        assert summary["total_events"] == 2
        assert summary["is_valid"]

    def test_merkle_tree(self):
        leaves = ["event1", "event2", "event3", "event4"]
        tree = MerkleTree(leaves)
        assert tree.get_root() != ""
        assert len(tree.tree) > 4

    def test_sha256(self):
        h = sha256("test")
        assert len(h) == 64
        assert h == sha256("test")  # Deterministic


class TestXAI:
    def setup_method(self):
        self.explainer = XAIExplainer()

    def test_explain_high_threat(self):
        event = UnifiedEvent(
            timestamp=datetime.utcnow(),
            source_ip="203.0.113.42",
            dest_port=443,
            event_action="denied",
            threat_score=75.0,
            anomaly_flags=["external_source", "sensitive_port"],
            mitre_technique="T1190",
            mitre_tactic="Initial Access",
        )
        explanation = self.explainer.explain(event)
        assert "203.0.113.42" in explanation
        assert "T1190" in explanation
        assert "HIGH" in explanation

    def test_explain_low_threat(self):
        event = UnifiedEvent(
            timestamp=datetime.utcnow(),
            source_ip="10.0.0.1",
            threat_score=5.0,
        )
        explanation = self.explainer.explain(event)
        assert "LOW" in explanation
        assert "internal" in explanation
