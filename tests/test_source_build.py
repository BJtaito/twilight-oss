import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import zipfile

from twilight.source_build import (
    FIXED_ZIP_TIMESTAMP,
    SOURCE_BUILD_LOCK_NAME,
    build_source_archive,
    inspect_source_build_lock,
    source_build_lock_digest,
    verify_source_archive,
)


class SourceBuildTests(unittest.TestCase):
    def _source_tree(self, root: Path) -> Path:
        (root / "src").mkdir(parents=True)
        (root / "requirements").mkdir()
        (root / "src" / "sample.py").write_text(
            "VALUE = 'deterministic'\n",
            encoding="utf-8",
        )
        (root / "requirements" / "runtime.lock").write_text(
            "Example-Package==1.2.3\n",
            encoding="utf-8",
        )
        (root / "pyproject.toml").write_text(
            "\n".join(
                (
                    "[build-system]",
                    'requires = ["setuptools>=75", "wheel"]',
                    'build-backend = "setuptools.build_meta"',
                    "",
                    "[project]",
                    'name = "source-build-test"',
                    'version = "1.0.0"',
                    'requires-python = ">=3.12"',
                    'dependencies = ["Example-Package>=1.2,<2"]',
                    "",
                    "[project.optional-dependencies]",
                    'gui = ["Example-GUI>=4,<5"]',
                    'build = ["Example-Builder>=6,<7"]',
                    "",
                )
            ),
            encoding="utf-8",
        )
        lock = {
            "document_type": "twilight-source-build-lock",
            "schema_version": "1.0",
            "python_version": "3.12",
            "archive": {
                "format": "zip-stored",
                "timestamp": "2020-01-01T00:00:00Z",
                "roots": ["requirements", "src"],
                "files": ["SOURCE_BUILD_LOCK.json", "pyproject.toml"],
                "excluded_directories": ["__pycache__", "build"],
                "excluded_names": [".DS_Store"],
                "excluded_suffixes": [".pyc", ".zip"],
            },
            "requirements": {
                "runtime": {
                    "file": "requirements/runtime.lock",
                    "packages": [
                        {"name": "Example-Package", "version": "1.2.3"}
                    ],
                }
            },
            "project_contract": {
                "requires_python": ">=3.12",
                "build_system_requires": ["setuptools>=75", "wheel"],
                "runtime_dependencies": ["Example-Package>=1.2,<2"],
                "gui_dependencies": ["Example-GUI>=4,<5"],
                "build_dependencies": ["Example-Builder>=6,<7"],
            },
            "boundary": {
                "exact_versions_locked": True,
                "additional_distributions_rejected": False,
                "artifact_hashes_locked": False,
                "publisher_signatures_verified": False,
                "source_archive_bytes_deterministic": True,
                "binary_reproducibility_proven": False,
            },
            "lock_digest": "",
        }
        lock["lock_digest"] = source_build_lock_digest(lock)
        (root / SOURCE_BUILD_LOCK_NAME).write_text(
            json.dumps(lock, indent=2),
            encoding="utf-8",
        )
        return root

    def test_current_repository_runtime_lock_is_healthy(self):
        root = Path(__file__).resolve().parents[1]
        report = inspect_source_build_lock(root)

        self.assertTrue(report["healthy"])
        self.assertEqual(report["counts"]["invalid"], 0)
        self.assertEqual(len(report["lock_digest"]), 64)

    def test_lock_check_detects_requirement_change_and_installed_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self._source_tree(Path(directory))
            healthy = inspect_source_build_lock(root)
            self.assertTrue(healthy["healthy"])

            with patch(
                "twilight.source_build.metadata.version",
                return_value="9.9.9",
            ):
                installed = inspect_source_build_lock(
                    root,
                    check_installed=True,
                )
            self.assertFalse(installed["healthy"])
            self.assertEqual(installed["counts"]["changed"], 1)

            (root / "requirements" / "runtime.lock").write_text(
                "Example-Package==1.2.4\n",
                encoding="utf-8",
            )
            changed = inspect_source_build_lock(root)
            self.assertFalse(changed["healthy"])
            self.assertGreaterEqual(changed["counts"]["changed"], 1)
            with self.assertRaisesRegex(
                ValueError,
                "dependency profile is not healthy",
            ):
                build_source_archive(root, root.parent / "blocked.zip")

    def test_archives_are_byte_identical_and_verify_without_extraction(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = self._source_tree(base / "source")
            first = base / "first.zip"
            second = base / "second.zip"
            build_source_archive(root, first)

            os.utime(root / "src" / "sample.py", (1_900_000_000, 1_900_000_000))
            build_source_archive(root, second)

            self.assertEqual(first.read_bytes(), second.read_bytes())
            report = verify_source_archive(first, source_root=root)
            self.assertTrue(report["healthy"])
            self.assertEqual(report["counts"]["verified"], 5)
            self.assertFalse((base / "SOURCE_ARCHIVE_MANIFEST.json").exists())

    def test_project_source_archive_includes_license_and_notices(self):
        root = Path(__file__).resolve().parents[1]
        license_paths = ("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md")
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "twilight-source.zip"
            build_source_archive(root, destination)
            with zipfile.ZipFile(destination) as archive:
                for name in license_paths:
                    with self.subTest(name=name):
                        self.assertEqual(archive.read(name), (root / name).read_bytes())

    def test_archive_remains_valid_but_source_comparison_detects_change(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = self._source_tree(base / "source")
            archive = base / "source.zip"
            build_source_archive(root, archive)
            (root / "src" / "sample.py").write_text(
                "VALUE = 'changed'\n",
                encoding="utf-8",
            )

            self.assertTrue(verify_source_archive(archive)["healthy"])
            compared = verify_source_archive(archive, source_root=root)
            self.assertFalse(compared["healthy"])
            self.assertEqual(compared["counts"]["changed"], 1)

    def test_verifier_rejects_traversal_compression_timestamp_and_order(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            cases = (
                ("traversal.zip", "../escaped.txt", zipfile.ZIP_STORED, FIXED_ZIP_TIMESTAMP),
                ("compressed.zip", "payload.txt", zipfile.ZIP_DEFLATED, FIXED_ZIP_TIMESTAMP),
                ("timestamp.zip", "payload.txt", zipfile.ZIP_STORED, (2024, 1, 1, 0, 0, 0)),
            )
            for name, member, compression, timestamp in cases:
                path = base / name
                info = zipfile.ZipInfo(member, timestamp)
                info.compress_type = compression
                with zipfile.ZipFile(path, "w") as output:
                    output.writestr(info, b"blocked")
                with self.subTest(name=name):
                    report = verify_source_archive(path)
                    self.assertFalse(report["healthy"])
                    self.assertEqual(report["counts"]["invalid"], 1)

            ordered = base / "order.zip"
            with zipfile.ZipFile(ordered, "w") as output:
                for member in ("z.txt", "a.txt"):
                    info = zipfile.ZipInfo(member, FIXED_ZIP_TIMESTAMP)
                    info.create_system = 3
                    info.external_attr = 0o100644 << 16
                    output.writestr(info, b"blocked")
            report = verify_source_archive(ordered)
            self.assertFalse(report["healthy"])
            self.assertIn("order", report["checks"][-1]["message"])
            self.assertFalse((base / "escaped.txt").exists())

    @unittest.skipUnless(hasattr(os, "symlink"), "symbolic links unavailable")
    def test_source_archive_rejects_selected_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = self._source_tree(base / "source")
            try:
                os.symlink(
                    root / "src" / "sample.py",
                    root / "src" / "linked.py",
                )
            except OSError as exc:
                self.skipTest(f"symbolic link creation unavailable: {exc}")

            with self.assertRaisesRegex(ValueError, "symbolic link"):
                build_source_archive(root, base / "blocked.zip")

    @unittest.skipUnless(hasattr(os, "symlink"), "symbolic links unavailable")
    def test_verifier_rejects_archive_path_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = self._source_tree(base / "source")
            archive = base / "source.zip"
            build_source_archive(root, archive)
            linked = base / "linked.zip"
            try:
                os.symlink(archive, linked)
            except OSError as exc:
                self.skipTest(f"symbolic link creation unavailable: {exc}")

            report = verify_source_archive(linked)
            self.assertFalse(report["healthy"])
            self.assertIn("symbolic link", report["checks"][-1]["message"])


if __name__ == "__main__":
    unittest.main()
