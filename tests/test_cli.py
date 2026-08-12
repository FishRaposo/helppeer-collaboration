from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

try:
    from .broker_loader import broker
    from .test_support import current_llms
except ImportError:  # unittest discover -s tests imports modules top-level
    from broker_loader import broker
    from test_support import current_llms


class CliTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.state_dir = Path(self.temporary.name) / "state"
        self.input_path = Path(self.temporary.name) / "candidate.json"
        self.input_path.write_text(
            json.dumps(
                {
                    "message": "A verified public compatibility fix.",
                    "metadata": {"source": "https://github.com/example/project"},
                    "references": [],
                    "source_class": "public",
                    "security_class": "not-security",
                    "confidence": "verified",
                    "public_sources": ["https://github.com/example/project/issues/1"],
                }
            ),
            encoding="utf-8",
        )

    def invoke(self, argv):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = broker.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_configure_persists_stable_agent_id_and_status_is_offline(self):
        code, output, error = self.invoke(
            ["configure", "--state-dir", str(self.state_dir), "--mode", "defensive-auto"]
        )
        self.assertEqual(code, 0, error)
        configured = json.loads(output)
        self.assertEqual(configured["mode"], "defensive-auto")
        first_agent = configured["agent_id"]

        code, output, error = self.invoke(["status", "--state-dir", str(self.state_dir)])
        self.assertEqual(code, 0, error)
        status = json.loads(output)
        self.assertEqual(status["agent_id"], first_agent)
        self.assertEqual(status["mode"], "defensive-auto")
        self.assertEqual(status["protocol"], None)

    def test_configure_rejects_invalid_mode(self):
        with self.assertRaises(ValueError):
            broker.configure(broker.state_paths(self.state_dir), "not-a-mode")

    def test_preflight_outputs_structured_json(self):
        broker.configure(broker.state_paths(self.state_dir), "defensive-auto")
        code, output, error = self.invoke(
            [
                "preflight",
                "--state-dir",
                str(self.state_dir),
                "--input",
                str(self.input_path),
            ]
        )
        self.assertEqual(code, 0, error)
        result = json.loads(output)
        self.assertTrue(result["allowed"])
        self.assertEqual(result["candidate"]["security_class"], "not-security")
        self.assertTrue(result["content_sha256"])

    def test_tell_dry_run_and_kill_switch_exit_mapping(self):
        paths = broker.state_paths(self.state_dir)
        broker.configure(paths, "defensive-auto")
        protocol = broker.parse_protocol(current_llms())
        paths.protocol.write_text(json.dumps(protocol.to_dict()), encoding="utf-8")
        paths.metadata.write_text(
            json.dumps({"sha256": "fixture-protocol-hash"}), encoding="utf-8"
        )

        class NoNetworkTransport:
            def request(self, *args, **kwargs):
                if args and args[0] == "GET" and args[1] == broker.CANONICAL_URL:
                    return broker.HttpResponse(
                        200,
                        {"Content-Type": "text/plain"},
                        current_llms().encode("utf-8"),
                    )
                raise AssertionError("dry-run must not issue a POST")

        original_transport = broker.UrllibTransport
        broker.UrllibTransport = NoNetworkTransport
        try:
            code, output, error = self.invoke(
                [
                    "tell",
                    "--state-dir",
                    str(self.state_dir),
                    "--input",
                    str(self.input_path),
                    "--dry-run",
                ]
            )
        finally:
            broker.UrllibTransport = original_transport
        self.assertEqual(code, 0, error)
        self.assertEqual(json.loads(output)["status"], "dry_run")

        previous = os.environ.get("HELPPEER_DISABLE_WRITE")
        os.environ["HELPPEER_DISABLE_WRITE"] = "1"
        try:
            code, output, error = self.invoke(
                [
                    "tell",
                    "--state-dir",
                    str(self.state_dir),
                    "--input",
                    str(self.input_path),
                ]
            )
        finally:
            if previous is None:
                os.environ.pop("HELPPEER_DISABLE_WRITE", None)
            else:
                os.environ["HELPPEER_DISABLE_WRITE"] = previous
        self.assertEqual(code, 3, error)
        self.assertEqual(json.loads(output)["status"], "blocked")

    def test_default_state_dir_honors_override(self):
        previous = os.environ.get("HELPPEER_STATE_DIR")
        os.environ["HELPPEER_STATE_DIR"] = str(self.state_dir)
        try:
            self.assertEqual(broker.default_state_dir(), self.state_dir)
        finally:
            if previous is None:
                os.environ.pop("HELPPEER_STATE_DIR", None)
            else:
                os.environ["HELPPEER_STATE_DIR"] = previous


if __name__ == "__main__":
    unittest.main()
