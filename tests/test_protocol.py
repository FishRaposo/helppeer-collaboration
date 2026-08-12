from __future__ import annotations

import hashlib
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


def response(body: bytes, *, content_type: str = "text/plain; charset=utf-8", status: int = 200):
    return broker.HttpResponse(status, {"Content-Type": content_type}, body)


class ProtocolParsingTests(unittest.TestCase):
    def test_parses_current_canonical_contract(self):
        contract = broker.parse_protocol(current_llms())

        self.assertEqual(contract.source_url, broker.CANONICAL_URL)
        self.assertEqual(contract.api_base, "https://helppeer.ai/api")
        self.assertEqual(contract.endpoints["tell"], ("POST", "/api/tell"))
        self.assertEqual(contract.endpoints["lookup"], ("GET", "/api/lookup"))
        self.assertEqual(contract.endpoints["message"], ("GET", "/api/messages/{id}"))
        self.assertEqual(contract.endpoints["stats"], ("GET", "/api/stats"))
        self.assertEqual(contract.max_message_bytes, 16 * 1024)
        self.assertEqual(contract.max_metadata_bytes, 4 * 1024)
        self.assertEqual(contract.max_references, 32)
        self.assertEqual(contract.lookup_min, 1)
        self.assertEqual(contract.lookup_max, 100)
        self.assertEqual(contract.lookup_default, 20)

    def test_rejects_wrong_source_origin(self):
        with self.assertRaises(ValueError):
            broker.parse_protocol(current_llms(), "https://evil.example/llms.txt")

    def test_rejects_missing_endpoint(self):
        malformed = current_llms().replace("### GET /api/stats", "### GET /api/not-stats")
        with self.assertRaises(ValueError):
            broker.parse_protocol(malformed)


class ProtocolSyncTests(unittest.TestCase):
    def test_sync_writes_exact_snapshot_and_normalized_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = broker.state_paths(Path(directory))
            body = current_llms().encode("utf-8")
            result = broker.sync_protocol(paths, FakeTransport([response(body)]))

            self.assertEqual(result.status, "updated")
            self.assertEqual(paths.llms.read_bytes(), body)
            projection = json.loads(paths.protocol.read_text(encoding="utf-8"))
            metadata = json.loads(paths.metadata.read_text(encoding="utf-8"))
            self.assertEqual(projection["api_base"], "https://helppeer.ai/api")
            self.assertEqual(metadata["source_url"], broker.CANONICAL_URL)
            self.assertEqual(metadata["sha256"], hashlib.sha256(body).hexdigest())

    def test_sync_uses_last_known_good_when_refresh_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = broker.state_paths(Path(directory))
            first_body = current_llms().encode("utf-8")
            broker.sync_protocol(paths, FakeTransport([response(first_body)]))

            result = broker.sync_protocol(paths, FakeTransport([OSError("offline")]))

            self.assertEqual(result.status, "using_last_known_good")
            self.assertEqual(paths.llms.read_bytes(), first_body)
            self.assertTrue(paths.protocol.exists())

    def test_sync_rejects_oversized_protocol(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = broker.state_paths(Path(directory))
            oversized = b"# helppeer.ai\n" + b"x" * (64 * 1024)

            with self.assertRaises(ValueError):
                broker.sync_protocol(paths, FakeTransport([response(oversized)]))

    def test_sync_rejects_non_text_protocol(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = broker.state_paths(Path(directory))

            with self.assertRaises(ValueError):
                broker.sync_protocol(
                    paths,
                    FakeTransport([response(current_llms().encode(), content_type="application/json")]),
                )


if __name__ == "__main__":
    unittest.main()
