from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from twilight.ctf_annotations import (
    CtfAnnotations,
    annotation_path,
    load_ctf_annotations,
    sample_sha256,
    save_ctf_annotations,
)


class CtfAnnotationsTests(unittest.TestCase):
    SHA256 = "a" * 64

    def test_missing_document_is_empty_and_evidence_digest_is_reused(self):
        primary = SimpleNamespace(
            evidence=[SimpleNamespace(id="file.sha256", value=self.SHA256.upper())]
        )
        with tempfile.TemporaryDirectory() as directory:
            annotations = load_ctf_annotations(directory, sample_sha256(primary))
        self.assertEqual(annotations, CtfAnnotations({}, {}))

    def test_aliases_and_markers_round_trip_by_sample_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            path = save_ctf_annotations(
                directory,
                self.SHA256,
                function_aliases={0x140001000: "verify_password"},
                markers={0x140001000: "yellow", 0x14000100A: "pink"},
            )
            restored = load_ctf_annotations(directory, self.SHA256)
            document = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(restored.function_aliases[0x140001000], "verify_password")
        self.assertEqual(restored.markers[0x14000100A], "pink")
        self.assertEqual(document["document_type"], "twilight-ctf-annotations")
        self.assertEqual(document["sample_sha256"], self.SHA256)
        self.assertEqual(document["function_aliases"], {"0x140001000": "verify_password"})

    def test_digest_mismatch_and_unsafe_values_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = annotation_path(directory, self.SHA256)
            path.parent.mkdir(parents=True)
            path.write_text(
                json.dumps(
                    {
                        "document_type": "twilight-ctf-annotations",
                        "schema_version": "1.0",
                        "sample_sha256": "b" * 64,
                        "function_aliases": {},
                        "markers": {},
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "digest"):
                load_ctf_annotations(directory, self.SHA256)
            with self.assertRaisesRegex(ValueError, "control"):
                save_ctf_annotations(
                    directory,
                    self.SHA256,
                    function_aliases={0x1000: "bad\nname"},
                    markers={},
                )
            with self.assertRaisesRegex(ValueError, "unsupported marker"):
                save_ctf_annotations(
                    directory,
                    self.SHA256,
                    function_aliases={},
                    markers={0x1000: "orange"},
                )

    def test_annotations_never_contain_target_path_or_file_content(self):
        with tempfile.TemporaryDirectory() as directory:
            secret_target = r"C:\Users\analyst\challenge.exe"
            path = save_ctf_annotations(
                directory,
                self.SHA256,
                function_aliases={0x401000: "check_flag"},
                markers={0x401005: "cyan"},
            )
            payload = path.read_text(encoding="utf-8")
        self.assertNotIn(secret_target, payload)
        self.assertNotIn("challenge.exe", payload)


if __name__ == "__main__":
    unittest.main()
