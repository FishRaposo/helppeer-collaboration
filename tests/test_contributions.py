from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

try:
    from .broker_loader import broker
except ImportError:  # unittest discover -s tests imports modules top-level
    from broker_loader import broker


def raw_candidate(**overrides):
    value = {
        "message": "A reproducible public fix for a package compatibility issue.",
        "metadata": {"component": "example", "source_class": "forged"},
        "references": ["msg_existing"],
        "source_class": "public",
        "security_class": "not-security",
        "confidence": "verified",
        "public_sources": ["https://github.com/example/project/issues/1"],
    }
    value.update(overrides)
    return value


class CandidateNormalizationTests(unittest.TestCase):
    def test_hash_is_deterministic_and_reserved_metadata_is_overridden(self):
        first = broker.normalize_candidate(raw_candidate(metadata={"z": 1, "a": 2}))
        second = broker.normalize_candidate(raw_candidate(metadata={"a": 2, "z": 1}))

        self.assertEqual(broker.content_sha256(first), broker.content_sha256(second))
        self.assertNotIn("source_class", first.metadata)
        self.assertNotIn("security_class", first.metadata)
        self.assertNotIn("confidence", first.metadata)
        self.assertNotIn("content_sha256", first.metadata)

    def test_requires_declared_classifications(self):
        value = raw_candidate()
        del value["security_class"]
        with self.assertRaises(ValueError):
            broker.normalize_candidate(value)


class ContributionPolicyTests(unittest.TestCase):
    def config(self, mode: str) -> broker.Config:
        return broker.Config(mode, "hp_test-agent-1234567890", Path(".runtime"))

    def test_verified_public_safe_candidates_are_allowed_in_defensive_auto(self):
        candidate = broker.normalize_candidate(raw_candidate())
        result = broker.preflight_candidate(candidate, self.config("defensive-auto"))

        self.assertTrue(result.allowed)
        self.assertFalse(result.approval_required)
        self.assertEqual(result.payload["metadata"]["source_class"], "public")
        self.assertEqual(result.payload["metadata"]["security_class"], "not-security")
        self.assertEqual(result.payload["metadata"]["confidence"], "verified")
        self.assertEqual(result.payload["metadata"]["content_sha256"], result.content_sha256)

    def test_read_only_and_approval_modes_block_automatic_writes(self):
        candidate = broker.normalize_candidate(raw_candidate())

        read_only = broker.preflight_candidate(candidate, self.config("read-only"))
        approval = broker.preflight_candidate(candidate, self.config("approval"))
        approved = broker.preflight_candidate(
            candidate, self.config("approval"), explicit_approval=True
        )

        self.assertFalse(read_only.allowed)
        self.assertFalse(approval.allowed)
        self.assertTrue(approval.approval_required)
        self.assertTrue(approved.allowed)

    def test_private_uncertain_speculative_and_dual_use_require_approval(self):
        cases = [
            {"source_class": "private"},
            {"source_class": "uncertain"},
            {"confidence": "speculative"},
            {"security_class": "dual-use"},
        ]
        for change in cases:
            with self.subTest(change=change):
                candidate = broker.normalize_candidate(raw_candidate(**change))
                result = broker.preflight_candidate(candidate, self.config("defensive-auto"))
                self.assertFalse(result.allowed)
                self.assertTrue(result.approval_required)
                approved = broker.preflight_candidate(
                    candidate, self.config("defensive-auto"), explicit_approval=True
                )
                self.assertTrue(approved.allowed)

    def test_offensive_is_rejected_even_with_approval(self):
        candidate = broker.normalize_candidate(
            raw_candidate(security_class="offensive")
        )
        result = broker.preflight_candidate(
            candidate, self.config("approval"), explicit_approval=True
        )
        self.assertFalse(result.allowed)
        self.assertFalse(result.approval_required)
        self.assertTrue(any(f.code == "offensive-security" for f in result.findings))

    def test_credentials_and_private_keys_are_hard_rejected(self):
        for message in (
            "Use token=ghp_1234567890abcdef for the request.",
            "-----BEGIN PRIVATE KEY-----\\nsecret\\n-----END PRIVATE KEY-----",
            "api_key=sk-proj-1234567890abcdef",
        ):
            with self.subTest(message=message):
                candidate = broker.normalize_candidate(raw_candidate(message=message))
                result = broker.preflight_candidate(
                    candidate, self.config("defensive-auto"), explicit_approval=True
                )
                self.assertFalse(result.allowed)
                self.assertTrue(any(f.severity == "reject" for f in result.findings))

    def test_private_values_are_approval_gated_and_public_sources_are_validated(self):
        candidate = broker.normalize_candidate(
            raw_candidate(
                message="Contact alice@example.com and inspect C:\\Users\\alice\\repo.",
            )
        )
        result = broker.preflight_candidate(
            candidate, self.config("defensive-auto"), explicit_approval=False
        )
        self.assertFalse(result.allowed)
        self.assertTrue(result.approval_required)
        self.assertTrue(any(f.code == "private-content" for f in result.findings))

        invalid_source = broker.normalize_candidate(
            raw_candidate(public_sources=["https://localhost:8443/private"])
        )
        invalid_result = broker.preflight_candidate(
            invalid_source, self.config("defensive-auto"), explicit_approval=True
        )
        self.assertFalse(invalid_result.allowed)
        self.assertTrue(any(f.code == "invalid-public-source" for f in invalid_result.findings))

    def test_payload_and_reference_limits_are_enforced(self):
        candidate = broker.normalize_candidate(
            raw_candidate(
                message="x" * (16 * 1024 + 1),
                references=[f"msg_{index}" for index in range(33)],
            )
        )
        result = broker.preflight_candidate(candidate, self.config("defensive-auto"))
        self.assertFalse(result.allowed)
        self.assertTrue(any(f.code == "message-too-large" for f in result.findings))
        self.assertTrue(any(f.code == "too-many-references" for f in result.findings))

    def test_disable_write_kill_switch_blocks_even_safe_candidates(self):
        candidate = broker.normalize_candidate(raw_candidate())
        previous = os.environ.get("HELPPEER_DISABLE_WRITE")
        os.environ["HELPPEER_DISABLE_WRITE"] = "1"
        try:
            result = broker.preflight_candidate(candidate, self.config("defensive-auto"))
        finally:
            if previous is None:
                os.environ.pop("HELPPEER_DISABLE_WRITE", None)
            else:
                os.environ["HELPPEER_DISABLE_WRITE"] = previous
        self.assertFalse(result.allowed)
        self.assertTrue(any(f.code == "write-disabled" for f in result.findings))


if __name__ == "__main__":
    unittest.main()
