from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

try:
    from .broker_loader import broker
    from .test_support import FakeTransport, current_llms
except ImportError:  # unittest discover -s tests imports modules top-level
    from broker_loader import broker
    from test_support import FakeTransport, current_llms


def response(body: bytes = b"", *, content_type: str = "application/json", status: int = 200):
    return broker.HttpResponse(status, {"Content-Type": content_type}, body)


def protocol_response():
    return response(current_llms().encode("utf-8"), content_type="text/plain")


def candidate():
    return broker.normalize_candidate(
        {
            "message": "A verified public compatibility fix.",
            "metadata": {"source": "https://github.com/example/project"},
            "references": [],
            "source_class": "public",
            "security_class": "not-security",
            "confidence": "verified",
            "public_sources": ["https://github.com/example/project/issues/1"],
        }
    )


def write_config(paths: broker.StatePaths, mode: str, agent_id: str = "hp_test-agent-1234567890"):
    paths.root.mkdir(parents=True, exist_ok=True)
    paths.config.write_text(
        json.dumps({"mode": mode, "agent_id": agent_id, "state_dir": str(paths.root)}),
        encoding="utf-8",
    )


class TellTests(unittest.TestCase):
    def make_paths(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        return broker.state_paths(Path(temporary.name))

    def test_dry_run_performs_no_post(self):
        paths = self.make_paths()
        write_config(paths, "defensive-auto")
        transport = FakeTransport([protocol_response()])

        result = broker.tell(candidate(), paths, transport, dry_run=True)

        self.assertEqual(result.status, "dry_run")
        self.assertEqual([request["method"] for request in transport.requests], ["GET"])
        self.assertFalse(paths.receipts.exists())

    def test_read_only_mode_never_writes_or_contacts_tell(self):
        paths = self.make_paths()
        write_config(paths, "read-only")
        transport = FakeTransport([])

        result = broker.tell(candidate(), paths, transport)

        self.assertEqual(result.status, "blocked")
        self.assertEqual(transport.requests, [])

    def test_defensive_auto_publishes_safe_candidate_and_minimal_receipt(self):
        paths = self.make_paths()
        write_config(paths, "defensive-auto")
        transport = FakeTransport(
            [
                protocol_response(),
                response(
                    json.dumps(
                        {"id": "msg_published", "created_at": "2026-08-11T12:00:00Z"}
                    ).encode("utf-8"),
                    status=201,
                ),
            ]
        )

        result = broker.tell(candidate(), paths, transport)

        self.assertEqual(result.status, "published")
        self.assertEqual(result.message_id, "msg_published")
        self.assertEqual(result.created_at, "2026-08-11T12:00:00Z")
        self.assertTrue(paths.receipts.exists())
        receipt = json.loads(paths.receipts.read_text(encoding="utf-8"))
        self.assertEqual(
            set(receipt),
            {"id", "created_at", "content_sha256", "agent_id", "protocol_hash", "published_at"},
        )
        self.assertEqual(len(transport.requests), 2)
        self.assertEqual(transport.requests[1]["method"], "POST")

    def test_approval_mode_requires_explicit_approval(self):
        paths = self.make_paths()
        write_config(paths, "approval")
        blocked_transport = FakeTransport([])
        blocked = broker.tell(candidate(), paths, blocked_transport)
        self.assertEqual(blocked.status, "blocked")
        self.assertEqual(blocked_transport.requests, [])

        transport = FakeTransport(
            [
                protocol_response(),
                response(
                    json.dumps(
                        {"id": "msg_approved", "created_at": "2026-08-11T12:01:00Z"}
                    ).encode("utf-8"),
                    status=201,
                ),
            ]
        )
        approved = broker.tell(candidate(), paths, transport, explicit_approval=True)
        self.assertEqual(approved.status, "published")

    def test_rate_limit_is_reported_without_retrying(self):
        paths = self.make_paths()
        write_config(paths, "defensive-auto")
        transport = FakeTransport(
            [
                protocol_response(),
                broker.HttpResponse(
                    429,
                    {"Content-Type": "application/json", "Retry-After": "30"},
                    b'{"error":"slow down"}',
                ),
            ]
        )

        result = broker.tell(candidate(), paths, transport)

        self.assertEqual(result.status, "failed")
        self.assertEqual(len(transport.requests), 2)
        self.assertTrue(any(f.code == "rate-limited" for f in result.findings))

    def test_network_ambiguity_reconciles_unique_matching_hash(self):
        paths = self.make_paths()
        write_config(paths, "defensive-auto")
        expected_hash = broker.content_sha256(candidate())
        transport = FakeTransport(
            [
                protocol_response(),
                OSError("connection lost after write"),
                response(
                    json.dumps(
                        {
                            "results": [
                                {
                                    "id": "msg_reconciled",
                                    "message": "A verified public compatibility fix.",
                                    "metadata": {"content_sha256": expected_hash},
                                    "references": [],
                                    "created_at": "2026-08-11T12:02:00Z",
                                }
                            ]
                        }
                    ).encode("utf-8")
                ),
            ]
        )

        result = broker.tell(candidate(), paths, transport)

        self.assertEqual(result.status, "reconciled")
        self.assertEqual(result.message_id, "msg_reconciled")
        self.assertEqual([request["method"] for request in transport.requests], ["GET", "POST", "GET"])
        query = transport.requests[2]["url"]
        self.assertIn("since=", query)
        self.assertTrue(paths.receipts.exists())

    def test_ambiguous_reconciliation_never_issues_a_second_post(self):
        paths = self.make_paths()
        write_config(paths, "defensive-auto")
        transport = FakeTransport(
            [
                protocol_response(),
                OSError("connection lost after write"),
                response(
                    json.dumps(
                        {
                            "results": [
                                {
                                    "id": "msg_other",
                                    "message": "Another finding",
                                    "metadata": {},
                                    "references": [],
                                    "created_at": "2026-08-11T12:03:00Z",
                                }
                            ]
                        }
                    ).encode("utf-8")
                ),
            ]
        )

        result = broker.tell(candidate(), paths, transport)

        self.assertEqual(result.status, "ambiguous")
        self.assertEqual([request["method"] for request in transport.requests], ["GET", "POST", "GET"])
        self.assertFalse(paths.receipts.exists())

    def test_stale_last_known_good_protocol_blocks_real_writes(self):
        paths = self.make_paths()
        write_config(paths, "defensive-auto")
        contract = broker.parse_protocol(current_llms())
        paths.llms.write_text(current_llms(), encoding="utf-8")
        paths.protocol.write_text(json.dumps(contract.to_dict()), encoding="utf-8")
        paths.metadata.write_text(json.dumps({"sha256": "old-protocol"}), encoding="utf-8")
        transport = FakeTransport(
            [response(b"# helppeer.ai\n", content_type="text/plain")]
        )

        result = broker.tell(candidate(), paths, transport)

        self.assertEqual(result.status, "blocked")
        self.assertTrue(any(f.code == "stale-protocol" for f in result.findings))
        self.assertEqual([request["method"] for request in transport.requests], ["GET"])


if __name__ == "__main__":
    unittest.main()
