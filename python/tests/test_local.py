"""Tests for local Nano backends (optional ONNX provider seam and local CLI subprocess)."""

from __future__ import annotations

import json
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

from milliframe import (
    Client,
    InferenceEvent,
    LocalRuntimeError,
    OnnxNanoBackend,
    SubprocessMfBackend,
    sha256_bytes,
)


def _fake_local_event(model_id: str = "pii-video") -> dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "session_id": "sess_local_001",
        "delivery_mode": "local_nano",
        "mode": "enforce",
        "runtime_ms": 12.5,
        "engine_bundle": "milliframe-nano 0.1.0",
        "engine_bundle_hash": "sha256:" + "4" * 64,
        "model_versions": {model_id: "2027.01"},
        "unavailable_modalities": [],
        "models": {model_id: {"detections": 2}},
        "ok": True,
        "fused_verdict": "ok",
        "reason_codes": [],
    }


class LocalNanoTest(unittest.TestCase):
    def test_onnx_nano_missing_extras_guidance(self) -> None:
        def fail_import(name: str) -> Any:
            raise ImportError(f"No module named {name}")

        backend = OnnxNanoBackend(_importer=fail_import)
        client = Client(runtime="local_nano", local_backend=backend)
        st = client.status()
        self.assertFalse(st.open)
        self.assertIn("milliframe[local]", st.message)

        with self.assertRaisesRegex(LocalRuntimeError, r"milliframe\[local\]"):
            client.analyze(b"sample-frame", model="pii-video")

    def test_onnx_nano_weight_hash_verification_and_runner(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            weight_path = Path(tmpdir) / "nano_weights.bin"
            weight_bytes = b"mock-nano-weights-payload"
            weight_path.write_bytes(weight_bytes)
            good_hash = sha256_bytes(weight_bytes)

            captured: dict[str, Any] = {}

            def runner(**kwargs: Any) -> dict[str, Any]:
                captured.update(kwargs)
                return _fake_local_event("pii-video")

            backend = OnnxNanoBackend(
                model_paths={"pii-video": weight_path},
                expected_sha256={"pii-video": good_hash},
                runner=runner,
                _importer=lambda _name: object(),
            )
            client = Client(runtime="local_nano", local_backend=backend)
            self.assertTrue(client.status().open)

            event = client.analyze(b"frame-bytes", model="pii-video@2027.01", mode="shadow")
            assert isinstance(event, InferenceEvent)
            self.assertEqual(event.delivery_mode, "local_nano")
            self.assertTrue(event.ok)
            self.assertEqual(captured["models"], ["pii-video"])
            self.assertEqual(captured["model_versions"], {"pii-video": "2027.01"})
            self.assertEqual(captured["mode"], "shadow")

            # Hash mismatch must fail closed.
            bad_backend = OnnxNanoBackend(
                model_paths={"pii-video": weight_path},
                expected_sha256={"pii-video": "sha256:" + "0" * 64},
                runner=runner,
                _importer=lambda _name: object(),
            )
            bad_client = Client(runtime="local_nano", local_backend=bad_backend)
            with self.assertRaisesRegex(LocalRuntimeError, "SHA-256 mismatch"):
                bad_client.analyze(b"frame-bytes", model="pii-video")

    def test_subprocess_mf_backend_missing_binary_and_execution(self) -> None:
        missing = SubprocessMfBackend(mf_bin="definitely-missing-milliframe-cli-binary")
        client_missing = Client(runtime="local_nano", local_backend=missing)
        self.assertFalse(client_missing.status().open)
        with self.assertRaisesRegex(LocalRuntimeError, "was not found"):
            client_missing.analyze(b"data", model="doc-forensics")

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            stub = tmp / "fake_mf.py"
            args_log = tmp / "args.json"
            pack_file = tmp / "doc-forensics.pack"
            pack_file.write_bytes(b"pack")

            stub.write_text(
                f"#!{sys.executable}\n"
                "import json, sys\n"
                f"open({str(args_log)!r}, 'w').write(json.dumps(sys.argv[1:]))\n"
                "if '--mode' in sys.argv and sys.argv[sys.argv.index('--mode') + 1] == 'shadow':\n"
                "    sys.stderr.write('refused in test\\n')\n"
                "    sys.exit(1)\n"
                f"print(json.dumps({_fake_local_event('doc-forensics')!r}))\n",
                encoding="utf-8",
            )
            stub.chmod(stub.stat().st_mode | stat.S_IEXEC)

            backend = SubprocessMfBackend(packs=[pack_file], mf_bin=str(stub))
            client = Client(runtime="local_nano", local_backend=backend)
            self.assertTrue(client.status().open)

            event = client.analyze(
                b"%PDF-1.7 raw bytes",
                model="doc-forensics",
                model_options={"doc-forensics": {"max_pages": 10}},
            )
            assert isinstance(event, InferenceEvent)
            self.assertEqual(event.model_versions["doc-forensics"], "2027.01")

            seen_args = json.loads(args_log.read_text(encoding="utf-8"))
            self.assertEqual(seen_args[0], "analyze")
            self.assertIn("--pack", seen_args)
            self.assertIn("--models", seen_args)
            self.assertIn("doc-forensics", seen_args)
            self.assertIn("--model-options", seen_args)
            # Temp file created for raw bytes should have been cleaned up.
            self.assertFalse(Path(seen_args[-1]).exists())

            # Non-zero CLI exit raises LocalRuntimeError with stderr.
            with self.assertRaisesRegex(LocalRuntimeError, "refused in test"):
                client.analyze(b"%PDF-1.7", model="doc-forensics", mode="shadow")

    def test_local_nano_rejects_remote_uri(self) -> None:
        client = Client(runtime="local_nano")
        with self.assertRaises(LocalRuntimeError):
            client.analyze(source_uri="https://example.com/clip.mp4", model="pii-video")


if __name__ == "__main__":
    unittest.main()
