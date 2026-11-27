import hashlib
import json
import shutil
import struct
import tempfile
import unittest
from pathlib import Path

from twilight.application_identity import (
    ApplicationIdentityError,
    EXPECTED_WINDOWS_ICON_SIZES,
    load_application_identity,
    locate_application_icon,
)


class ApplicationIdentityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.repository = Path(__file__).parents[1]

    def _copy_assets(self, destination: Path) -> Path:
        root = destination / "package"
        shutil.copytree(self.repository / "assets", root / "assets")
        return root

    def test_repository_icon_identity_is_complete_and_measured(self):
        identity = load_application_identity(self.repository)

        self.assertEqual(identity["application_name"], "TWILIGHT")
        self.assertEqual(
            identity["windows"]["sizes"],
            list(EXPECTED_WINDOWS_ICON_SIZES),
        )
        self.assertEqual(identity["master"]["width"], 1254)
        self.assertEqual(identity["master"]["height"], 1254)
        self.assertTrue(Path(identity["master_path"]).is_file())
        self.assertTrue(Path(identity["windows_path"]).is_file())
        self.assertFalse(
            identity["boundary"]["icon_is_publisher_authentication"]
        )

    def test_tampered_asset_hash_and_ico_directory_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self._copy_assets(Path(directory))
            metadata_path = root / "assets" / "twilight-icon.json"
            document = json.loads(metadata_path.read_text(encoding="utf-8"))
            document["master"]["sha256"] = "a" * 64
            metadata_path.write_text(json.dumps(document), encoding="utf-8")
            with self.assertRaisesRegex(
                ApplicationIdentityError,
                "hash does not match",
            ):
                load_application_identity(root)

            shutil.copy2(
                self.repository / "assets" / "twilight-icon.json",
                metadata_path,
            )
            icon_path = root / "assets" / "twilight.ico"
            icon_path.write_bytes(icon_path.read_bytes()[:64])
            with self.assertRaisesRegex(
                ApplicationIdentityError,
                "size does not match",
            ):
                load_application_identity(root)

    def test_ico_payload_structure_is_checked_after_hashes_match(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self._copy_assets(Path(directory))
            icon_path = root / "assets" / "twilight.ico"
            raw = bytearray(icon_path.read_bytes())
            second_entry = 6 + 16
            payload_offset = struct.unpack_from(
                "<I",
                raw,
                second_entry + 12,
            )[0]
            struct.pack_into("<i", raw, payload_offset + 4, 127)
            icon_path.write_bytes(raw)

            metadata_path = root / "assets" / "twilight-icon.json"
            metadata = json.loads(
                metadata_path.read_text(encoding="utf-8")
            )
            metadata["windows"]["sha256"] = hashlib.sha256(raw).hexdigest()
            metadata_path.write_text(json.dumps(metadata), encoding="utf-8")

            with self.assertRaisesRegex(
                ApplicationIdentityError,
                "DIB icon payload dimensions",
            ):
                load_application_identity(root)

    def test_symbolic_link_asset_is_rejected_when_supported(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self._copy_assets(Path(directory))
            icon_path = root / "assets" / "twilight-icon.png"
            original_path = root / "assets" / "master-original.png"
            icon_path.replace(original_path)
            try:
                icon_path.symlink_to(original_path)
            except OSError:
                self.skipTest("symlink creation requires extra privileges")
            with self.assertRaisesRegex(
                ApplicationIdentityError,
                "symbolic link",
            ):
                load_application_identity(root)

    def test_runtime_locator_finds_the_measured_source_icon(self):
        located = locate_application_icon()

        self.assertIsNotNone(located)
        self.assertEqual(
            located,
            self.repository / "assets" / "twilight-icon.png",
        )

    def test_windows_installer_accepts_and_prechecks_schema_1_2_identity(self):
        installer = (
            self.repository / "scripts" / "install_windows_portable.ps1"
        ).read_text(encoding="utf-8")

        self.assertIn('@("1.0", "1.1", "1.2")', installer)
        for relative in (
            "assets/twilight-icon.json",
            "assets/twilight-icon.png",
            "assets/twilight.ico",
        ):
            self.assertIn(relative, installer)
        self.assertIn(
            "Application Identity descriptor does not match its Manifest row",
            installer,
        )


if __name__ == "__main__":
    unittest.main()
