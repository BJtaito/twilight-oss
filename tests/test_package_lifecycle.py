import hashlib
import json
import os
import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from twilight.authenticode import (
    WinTrustObservation,
    WinTrustSignatureObservation,
)
from twilight.evidence_schema import inspect_evidence_document
from twilight.package_lifecycle import (
    PackageLifecycleError,
    compare_versions,
    inspect_package,
    install_verified_package,
    stage_package_archive,
    write_package_health_json,
)
from twilight.package_trust import (
    AUTHENTICODE_RELEASE_PROFILE,
    PACKAGE_TRUST_POLICY_NAME,
    build_development_trust_policy,
    build_release_trust_policy,
    package_manifest_inventory_digest,
    package_trust_policy_digest,
    validate_package_trust_policy,
)


def _trusted_release_observation(
    *,
    timestamp_certificate_sha256: str = "e" * 64,
    secondary_signature_count: int = 0,
    signature_source: str = "embedded",
) -> WinTrustObservation:
    primary = WinTrustSignatureObservation(
        index=0,
        status_code=0,
        signer_certificate_sha256="d" * 64,
        signer_certificate_bytes=1_024,
        signer_subject="CN=TWILIGHT Test Publisher",
        timestamp_certificate_sha256=timestamp_certificate_sha256,
        timestamp_certificate_bytes=2_048,
        timestamp_subject="CN=TWILIGHT Test TSA",
        timestamp_signer_count=1,
    )
    return WinTrustObservation(
        True,
        0,
        "trusted test signature",
        signer_certificate_sha256="d" * 64,
        signer_certificate_bytes=1_024,
        signer_subject="CN=TWILIGHT Test Publisher",
        timestamp_present=True,
        timestamp_signer_count=1,
        timestamp_certificate_sha256=timestamp_certificate_sha256,
        timestamp_certificate_bytes=2_048,
        timestamp_subject="CN=TWILIGHT Test TSA",
        secondary_signature_count=secondary_signature_count,
        signatures=(
            primary,
            *(
                (
                    WinTrustSignatureObservation(
                        index=1,
                        status_code=0,
                        signer_certificate_sha256="f" * 64,
                        signer_certificate_bytes=1_024,
                        signer_subject="CN=Unexpected Nested Signer",
                    ),
                )
                if secondary_signature_count
                else ()
            ),
        ),
        signature_source=signature_source,
        catalog_lookup_performed=signature_source == "catalog",
        catalog_hash_algorithm=(
            "SHA256" if signature_source == "catalog" else None
        ),
        catalog_member_tag=(
            "a" * 64 if signature_source == "catalog" else None
        ),
        revocation_checked=True,
        network_requested=True,
    )


def _create_package(
    root: Path,
    *,
    version: str = "0.1.0a54",
    files: dict[str, bytes] | None = None,
) -> Path:
    root.mkdir(parents=True)
    payloads = files or {
        "Twilight/Twilight.exe": b"gui",
        "TwilightCLI/TwilightCLI.exe": b"cli",
        "START_TWILIGHT.bat": b"@echo off\r\n",
    }
    rows = []
    for relative, payload in payloads.items():
        path = root.joinpath(*relative.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        rows.append(
            {
                "path": relative,
                "bytes": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
            }
        )
    manifest = {
        "document_type": "twilight-package-manifest",
        "schema_version": "1.0",
        "package_id": "Twilight-windows-test",
        "twilight_version": version,
        "source_commit": "a" * 40,
        "architecture": "windows-x64",
        "native_scanner": True,
        "files": rows,
    }
    (root / "PACKAGE_MANIFEST.json").write_text(
        json.dumps(manifest),
        encoding="utf-8",
    )
    return root


def _write_policy_package(
    root: Path,
    *,
    release: bool = False,
    certificate_sha256: str = "d" * 64,
) -> dict:
    manifest_path = root / "PACKAGE_MANIFEST.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["schema_version"] = "1.1"
    package_id = manifest["package_id"]
    if release:
        policy = {
            "document_type": "twilight-package-trust-policy",
            "schema_version": "1.2",
            "policy_id": "twilight-authenticode-release-test-v3",
            "profile": AUTHENTICODE_RELEASE_PROFILE,
            "package_id": package_id,
            "publisher": {
                "identity_pinned": True,
                "subject": "CN=TWILIGHT Test Publisher",
                "leaf_certificate_sha256": certificate_sha256,
            },
            "timestamp_authority": {
                "identity_pinned": True,
                "subject": "CN=TWILIGHT Test TSA",
                "leaf_certificate_sha256": "e" * 64,
            },
            "inventory": {
                "manifest_inventory_sha256": (
                    package_manifest_inventory_digest(manifest)
                ),
                "external_anchor_required": True,
            },
            "required_signatures": [
                {
                    "path": "Twilight/Twilight.exe",
                    "signature_type": "embedded-authenticode",
                },
                {
                    "path": "TwilightCLI/TwilightCLI.exe",
                    "signature_type": "embedded-authenticode",
                },
            ],
            "release_requirements": {
                "external_policy_digest_required": True,
                "offline_authenticode_required": False,
                "online_revocation_required": True,
                "publisher_certificate_pin_required": True,
                "timestamp_required": True,
                "timestamp_authority_pin_required": True,
                "nested_signature_inventory_required": True,
                "secondary_signatures_allowed": False,
                "fresh_revocation_required": True,
            },
            "boundary": {
                "policy_embedded_in_package": True,
                "policy_self_authenticating": False,
                "manifest_authenticated_by_policy": False,
                "archive_authenticated_by_policy": False,
                "target_execution_required": False,
                "file_safety_claimed": False,
            },
        }
        policy["policy_digest"] = package_trust_policy_digest(policy)
    else:
        policy = build_development_trust_policy(package_id=package_id)
    payload = (json.dumps(policy, ensure_ascii=False, indent=2) + "\n").encode(
        "utf-8"
    )
    (root / PACKAGE_TRUST_POLICY_NAME).write_bytes(payload)
    file_digest = hashlib.sha256(payload).hexdigest()
    manifest["trust_policy"] = {
        "path": PACKAGE_TRUST_POLICY_NAME,
        "profile": policy["profile"],
        "sha256": file_digest,
    }
    manifest["files"].append(
        {
            "path": PACKAGE_TRUST_POLICY_NAME,
            "bytes": len(payload),
            "sha256": file_digest,
        }
    )
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    return policy


def _write_identity_package(root: Path) -> dict:
    repository = Path(__file__).parents[1]
    policy = _write_policy_package(root)
    shutil.copytree(repository / "assets", root / "assets")
    manifest_path = root / "PACKAGE_MANIFEST.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["schema_version"] = "1.2"
    for path in sorted((root / "assets").rglob("*")):
        if not path.is_file():
            continue
        payload = path.read_bytes()
        manifest["files"].append(
            {
                "path": path.relative_to(root).as_posix(),
                "bytes": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
            }
        )
    identity = json.loads(
        (root / "assets" / "twilight-icon.json").read_text(
            encoding="utf-8"
        )
    )
    metadata = (root / "assets" / "twilight-icon.json").read_bytes()
    manifest["application_identity"] = {
        "path": "assets/twilight-icon.json",
        "sha256": hashlib.sha256(metadata).hexdigest(),
        "master_sha256": identity["master"]["sha256"],
        "windows_sha256": identity["windows"]["sha256"],
    }
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    return policy


class PackageLifecycleTests(unittest.TestCase):
    def test_current_manifest_measures_application_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = _create_package(Path(directory) / "package")
            _write_identity_package(root)
            report = inspect_package(root)

        identity = report["package"]["application_identity"]
        self.assertTrue(report["healthy"])
        self.assertTrue(report["installable"])
        self.assertEqual(
            report["package"]["manifest_schema_version"],
            "1.2",
        )
        self.assertTrue(identity["required"])
        self.assertTrue(identity["valid"])
        self.assertEqual(identity["status"], "verified")
        self.assertEqual(
            identity["sizes"],
            [256, 128, 64, 48, 32, 24, 16],
        )
        self.assertFalse(
            identity["boundary"]["icon_is_publisher_authentication"]
        )
        compatibility = inspect_evidence_document(report)
        self.assertTrue(compatibility["compatibility"]["compatible"])

        stored_a71_health = json.loads(json.dumps(report))
        stored_a71_health["schema_version"] = "1.1"
        stored_a71_health["package"].pop("application_identity")
        legacy_compatibility = inspect_evidence_document(stored_a71_health)
        self.assertTrue(
            legacy_compatibility["compatibility"]["compatible"]
        )
        self.assertEqual(
            legacy_compatibility["compatibility"]["status"],
            "backward_compatible",
        )

        identity["boundary"]["icon_is_publisher_authentication"] = True
        tampered = inspect_evidence_document(report)
        self.assertFalse(tampered["compatibility"]["compatible"])
        self.assertIn(
            "package_identity_boundary_invalid",
            {item["code"] for item in tampered["checks"]},
        )

    def test_tampered_or_invalid_application_identity_is_not_installable(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            tampered = _create_package(base / "tampered")
            _write_identity_package(tampered)
            icon_path = tampered / "assets" / "twilight-icon.png"
            icon_path.write_bytes(icon_path.read_bytes() + b"tampered")
            tampered_report = inspect_package(tampered)

            invalid = _create_package(base / "invalid")
            _write_identity_package(invalid)
            metadata_path = invalid / "assets" / "twilight-icon.json"
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            metadata["boundary"]["icon_is_code_signature"] = True
            payload = json.dumps(metadata).encode("utf-8")
            metadata_path.write_bytes(payload)
            manifest_path = invalid / "PACKAGE_MANIFEST.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            row = next(
                row
                for row in manifest["files"]
                if row["path"] == "assets/twilight-icon.json"
            )
            row["bytes"] = len(payload)
            row["sha256"] = hashlib.sha256(payload).hexdigest()
            manifest["application_identity"]["sha256"] = row["sha256"]
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            invalid_report = inspect_package(invalid)

        self.assertFalse(tampered_report["healthy"])
        self.assertFalse(tampered_report["installable"])
        self.assertEqual(
            tampered_report["package"]["application_identity"]["status"],
            "inventory-invalid",
        )
        self.assertFalse(invalid_report["healthy"])
        self.assertFalse(invalid_report["installable"])
        self.assertEqual(
            invalid_report["package"]["application_identity"]["status"],
            "identity-invalid",
        )

    def test_release_policy_builder_pins_complete_signing_contract(self):
        policy = build_release_trust_policy(
            package_id="Twilight-windows-release",
            manifest_inventory_sha256="a" * 64,
            publisher_subject="CN=TWILIGHT Release Publisher",
            publisher_certificate_sha256="b" * 64,
            timestamp_authority_subject="CN=TWILIGHT Test TSA",
            timestamp_authority_certificate_sha256="c" * 64,
            required_paths=(
                "Twilight/Twilight.exe",
                "TwilightCLI/TwilightCLI.exe",
            ),
        )
        self.assertEqual(policy["profile"], AUTHENTICODE_RELEASE_PROFILE)
        self.assertTrue(
            policy["release_requirements"]["timestamp_required"]
        )
        self.assertEqual(
            policy["inventory"]["manifest_inventory_sha256"],
            "a" * 64,
        )
        self.assertEqual(policy["schema_version"], "1.2")
        self.assertEqual(
            policy["timestamp_authority"]["leaf_certificate_sha256"],
            "c" * 64,
        )
        self.assertTrue(
            policy["release_requirements"][
                "nested_signature_inventory_required"
            ]
        )
        self.assertFalse(
            policy["release_requirements"]["secondary_signatures_allowed"]
        )
        self.assertTrue(
            policy["release_requirements"]["online_revocation_required"]
        )
        self.assertTrue(
            policy["release_requirements"]["fresh_revocation_required"]
        )
        self.assertEqual(
            policy["policy_digest"],
            package_trust_policy_digest(policy),
        )

        with self.assertRaisesRegex(
            ValueError,
            "publisher subject",
        ):
            build_release_trust_policy(
                package_id="Twilight-windows-release",
                manifest_inventory_sha256="a" * 64,
                publisher_subject=" CN=leading-space",
                publisher_certificate_sha256="b" * 64,
                timestamp_authority_subject="CN=TWILIGHT Test TSA",
                timestamp_authority_certificate_sha256="c" * 64,
                required_paths=("Twilight/Twilight.exe",),
            )

    def test_package_trust_1_1_and_health_1_4_remain_read_compatible(self):
        policy = build_release_trust_policy(
            package_id="Twilight-windows-release",
            manifest_inventory_sha256="a" * 64,
            publisher_subject="CN=TWILIGHT Release Publisher",
            publisher_certificate_sha256="b" * 64,
            timestamp_authority_subject="CN=TWILIGHT Test TSA",
            timestamp_authority_certificate_sha256="c" * 64,
            required_paths=("Twilight/Twilight.exe",),
        )
        policy["schema_version"] = "1.1"
        policy["policy_id"] = "twilight-authenticode-release-v2"
        requirements = policy["release_requirements"]
        requirements["offline_authenticode_required"] = True
        requirements.pop("online_revocation_required")
        requirements["fresh_revocation_required"] = False
        policy["policy_digest"] = package_trust_policy_digest(policy)
        self.assertEqual(
            validate_package_trust_policy(policy)["schema_version"],
            "1.1",
        )

        with tempfile.TemporaryDirectory() as directory:
            root = _create_package(Path(directory) / "package")
            _write_policy_package(root)
            report = inspect_package(root)
        report["schema_version"] = "1.4"
        compatibility = inspect_evidence_document(report)
        self.assertTrue(compatibility["compatibility"]["compatible"])
        self.assertEqual(
            compatibility["compatibility"]["status"],
            "backward_compatible",
        )

    def test_development_policy_separates_inventory_install_and_release_state(self):
        with tempfile.TemporaryDirectory() as directory:
            root = _create_package(Path(directory) / "package")
            policy = _write_policy_package(root)
            report = inspect_package(root)

        self.assertTrue(report["healthy"])
        self.assertTrue(report["installable"])
        self.assertFalse(report["release_ready"])
        self.assertEqual(report["schema_version"], "1.5")
        self.assertEqual(report["trust"]["status"], "development-unsigned")
        self.assertEqual(
            report["trust"]["policy"]["policy_digest"],
            policy["policy_digest"],
        )
        self.assertFalse(
            report["trust"]["boundary"][
                "inventory_hashes_are_publisher_authentication"
            ]
        )
        compatibility = inspect_evidence_document(report)
        self.assertTrue(compatibility["compatibility"]["compatible"])

    def test_release_policy_requires_verification_and_independent_anchor(self):
        with tempfile.TemporaryDirectory() as directory:
            root = _create_package(Path(directory) / "package")
            policy = _write_policy_package(root, release=True)

            pending = inspect_package(root)
            self.assertTrue(pending["healthy"])
            self.assertFalse(pending["installable"])
            self.assertEqual(
                pending["trust"]["status"],
                "verification-required",
            )
            with self.assertRaisesRegex(
                PackageLifecycleError,
                "not installable",
            ):
                install_verified_package(root, Path(directory) / "installed")

            without_anchor = inspect_package(
                root,
                verify_signatures=True,
                approve_trust_verification=True,
                approve_revocation_network=True,
                authenticode_adapter=lambda _path: _trusted_release_observation(),
            )
            self.assertEqual(
                without_anchor["trust"]["status"],
                "policy-anchor-required",
            )
            self.assertFalse(without_anchor["release_ready"])

            verified = inspect_package(
                root,
                verify_signatures=True,
                approve_trust_verification=True,
                approve_revocation_network=True,
                expected_policy_sha256=policy["policy_digest"],
                authenticode_adapter=lambda _path: _trusted_release_observation(),
            )
            installed = install_verified_package(
                root,
                Path(directory) / "installed-release",
                verify_signatures=True,
                approve_trust_verification=True,
                approve_revocation_network=True,
                expected_policy_sha256=policy["policy_digest"],
                authenticode_adapter=lambda _path: _trusted_release_observation(),
            )

        self.assertTrue(verified["healthy"])
        self.assertTrue(verified["installable"])
        self.assertTrue(verified["release_ready"])
        self.assertEqual(verified["trust"]["status"], "release-ready")
        self.assertTrue(
            verified["trust"]["signature_verification"][
                "network_approved_for_this_run"
            ]
        )
        self.assertTrue(installed["release_ready"])
        self.assertEqual(installed["trust"]["status"], "release-ready")
        self.assertEqual(
            len(verified["trust"]["signature_verification"]["files"]),
            2,
        )
        self.assertTrue(
            all(
                row["publisher_certificate_match"]
                for row in verified["trust"]["signature_verification"]["files"]
            )
        )
        self.assertTrue(
            all(
                row["trusted_current"]
                and row["revocation_checked"]
                and row["network_requested"]
                and row["revocation_requirement_met"]
                for row in verified["trust"]["signature_verification"]["files"]
            )
        )
        self.assertTrue(
            inspect_evidence_document(verified)["compatibility"]["compatible"]
        )

    def test_release_policy_requires_separate_revocation_network_approval(self):
        with tempfile.TemporaryDirectory() as directory:
            root = _create_package(Path(directory) / "package")
            policy = _write_policy_package(root, release=True)
            report = inspect_package(
                root,
                verify_signatures=True,
                approve_trust_verification=True,
                expected_policy_sha256=policy["policy_digest"],
                authenticode_adapter=lambda _path: _trusted_release_observation(),
            )

        self.assertFalse(report["release_ready"])
        self.assertEqual(report["trust"]["status"], "trust-policy-invalid")
        self.assertIn("network approval", report["trust"]["message"])

    def test_release_policy_fails_closed_without_publisher_identity_extraction(self):
        with tempfile.TemporaryDirectory() as directory:
            root = _create_package(Path(directory) / "package")
            policy = _write_policy_package(root, release=True)
            report = inspect_package(
                root,
                verify_signatures=True,
                approve_trust_verification=True,
                approve_revocation_network=True,
                expected_policy_sha256=policy["policy_digest"],
                authenticode_adapter=lambda _path: WinTrustObservation(
                    True,
                    0,
                    "trusted but identity unavailable",
                    revocation_checked=True,
                    network_requested=True,
                ),
            )

        self.assertTrue(report["healthy"])
        self.assertFalse(report["installable"])
        self.assertFalse(report["release_ready"])
        self.assertEqual(
            report["trust"]["status"],
            "publisher-identity-unverified",
        )

    def test_release_policy_rejects_catalog_trust_for_embedded_requirement(self):
        with tempfile.TemporaryDirectory() as directory:
            root = _create_package(Path(directory) / "package")
            policy = _write_policy_package(root, release=True)
            report = inspect_package(
                root,
                verify_signatures=True,
                approve_trust_verification=True,
                approve_revocation_network=True,
                expected_policy_sha256=policy["policy_digest"],
                authenticode_adapter=lambda _path: _trusted_release_observation(
                    signature_source="catalog"
                ),
            )

        self.assertTrue(report["healthy"])
        self.assertFalse(report["installable"])
        self.assertFalse(report["release_ready"])
        self.assertEqual(report["trust"]["status"], "embedded-signature-required")
        rows = report["trust"]["signature_verification"]["files"]
        self.assertTrue(rows)
        self.assertTrue(all(row["observed_signature_source"] == "catalog" for row in rows))
        self.assertTrue(
            all(not row["embedded_signature_requirement_met"] for row in rows)
        )

    def test_release_policy_pins_timestamp_authority_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = _create_package(Path(directory) / "package")
            policy = _write_policy_package(root, release=True)
            report = inspect_package(
                root,
                verify_signatures=True,
                approve_trust_verification=True,
                approve_revocation_network=True,
                expected_policy_sha256=policy["policy_digest"],
                authenticode_adapter=lambda _path: _trusted_release_observation(
                    timestamp_certificate_sha256="9" * 64,
                ),
            )

        self.assertFalse(report["installable"])
        self.assertFalse(report["release_ready"])
        self.assertEqual(
            report["trust"]["status"],
            "timestamp-authority-unverified",
        )
        rows = report["trust"]["signature_verification"]["files"]
        self.assertTrue(rows)
        self.assertFalse(
            rows[0]["timestamp_authority_certificate_match"]
        )

    def test_release_policy_rejects_secondary_authenticode_signatures(self):
        with tempfile.TemporaryDirectory() as directory:
            root = _create_package(Path(directory) / "package")
            policy = _write_policy_package(root, release=True)
            report = inspect_package(
                root,
                verify_signatures=True,
                approve_trust_verification=True,
                approve_revocation_network=True,
                expected_policy_sha256=policy["policy_digest"],
                authenticode_adapter=lambda _path: _trusted_release_observation(
                    secondary_signature_count=1,
                ),
            )

        self.assertFalse(report["installable"])
        self.assertFalse(report["release_ready"])
        self.assertEqual(
            report["trust"]["status"],
            "unexpected-secondary-signatures",
        )
        rows = report["trust"]["signature_verification"]["files"]
        self.assertEqual(rows[0]["secondary_signature_count"], 1)
        self.assertFalse(rows[0]["signature_inventory_requirement_met"])

    def test_release_policy_anchors_complete_manifest_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = _create_package(Path(directory) / "package")
            policy = _write_policy_package(root, release=True)
            manifest_path = root / "PACKAGE_MANIFEST.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["source_commit"] = "e" * 40
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

            report = inspect_package(
                root,
                verify_signatures=True,
                approve_trust_verification=True,
                approve_revocation_network=True,
                expected_policy_sha256=policy["policy_digest"],
                authenticode_adapter=lambda _path: _trusted_release_observation(),
            )

        self.assertTrue(report["healthy"])
        self.assertFalse(report["installable"])
        self.assertEqual(
            report["trust"]["status"],
            "manifest-inventory-anchor-mismatch",
        )
        self.assertFalse(
            report["trust"]["inventory"]["manifest_inventory_match"]
        )

    def test_release_request_cannot_downgrade_to_unsigned_profiles(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            legacy = _create_package(base / "legacy")
            legacy_report = inspect_package(
                legacy,
                verify_signatures=True,
                approve_trust_verification=True,
                expected_policy_sha256="a" * 64,
            )
            self.assertFalse(legacy_report["installable"])
            self.assertEqual(
                legacy_report["trust"]["status"],
                "legacy-policy-downgrade-blocked",
            )

            development = _create_package(base / "development")
            _write_policy_package(development)
            development_report = inspect_package(
                development,
                verify_signatures=True,
                approve_trust_verification=True,
                expected_policy_sha256="a" * 64,
            )

        self.assertTrue(development_report["healthy"])
        self.assertFalse(development_report["installable"])
        self.assertEqual(
            development_report["trust"]["status"],
            "development-unsigned",
        )

    def test_tampered_trust_policy_is_reported_and_not_installable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = _create_package(Path(directory) / "package")
            _write_policy_package(root)
            (root / PACKAGE_TRUST_POLICY_NAME).write_text(
                '{"tampered":true}',
                encoding="utf-8",
            )
            report = inspect_package(root)

        self.assertFalse(report["healthy"])
        self.assertFalse(report["installable"])
        self.assertEqual(report["trust"]["status"], "trust-policy-invalid")

    def test_trust_policy_descriptor_must_match_manifest_row(self):
        with tempfile.TemporaryDirectory() as directory:
            root = _create_package(Path(directory) / "package")
            _write_policy_package(root)
            manifest_path = root / "PACKAGE_MANIFEST.json"
            manifest = json.loads(
                manifest_path.read_text(encoding="utf-8")
            )
            manifest["trust_policy"]["sha256"] = "f" * 64
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

            with self.assertRaisesRegex(
                PackageLifecycleError,
                "trust_policy descriptor does not match",
            ):
                inspect_package(root)

    def test_package_health_distinguishes_modified_missing_and_unexpected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = _create_package(Path(directory) / "package")
            healthy = inspect_package(root)
            self.assertTrue(healthy["healthy"])
            self.assertEqual(healthy["counts"]["verified"], 3)

            (root / "Twilight" / "Twilight.exe").write_bytes(b"changed")
            (root / "TwilightCLI" / "TwilightCLI.exe").unlink()
            (root / "extra.dll").write_bytes(b"extra")
            changed = inspect_package(root)
            self.assertFalse(changed["healthy"])
            self.assertEqual(changed["counts"]["modified"], 1)
            self.assertEqual(changed["counts"]["missing"], 1)
            self.assertEqual(changed["counts"]["unexpected"], 1)

    def test_workspace_and_user_data_are_outside_package_integrity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = _create_package(Path(directory) / "package")
            (root / "workspaces" / "case.json").parent.mkdir()
            (root / "workspaces" / "case.json").write_text("{}", encoding="utf-8")
            (root / "user-data" / "settings.json").parent.mkdir()
            (root / "user-data" / "settings.json").write_text("{}", encoding="utf-8")
            report = inspect_package(root)
            self.assertTrue(report["healthy"])
            self.assertEqual(report["counts"]["unexpected"], 0)

    def test_manifest_rejects_case_insensitive_duplicates_and_traversal(self):
        with tempfile.TemporaryDirectory() as directory:
            root = _create_package(Path(directory) / "package")
            manifest_path = root / "PACKAGE_MANIFEST.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            duplicate = dict(manifest["files"][0])
            duplicate["path"] = duplicate["path"].upper()
            manifest["files"].append(duplicate)
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(
                PackageLifecycleError, "duplicate case-insensitive"
            ):
                inspect_package(root)

            manifest["files"][-1]["path"] = "../outside.exe"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(PackageLifecycleError, "traversal"):
                inspect_package(root)

    def test_manifest_validates_optional_source_build_provenance(self):
        with tempfile.TemporaryDirectory() as directory:
            root = _create_package(Path(directory) / "package")
            manifest_path = root / "PACKAGE_MANIFEST.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["build_provenance"] = {
                "source_build_lock_digest": "b" * 64,
                "dependency_profile": "windows-build",
                "dependency_digest": "c" * 64,
                "source_archive_reproducibility": "deterministic-source-only",
                "binary_reproducibility_proven": False,
                "artifact_hashes_locked": False,
            }
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            report = inspect_package(root)
            self.assertTrue(report["healthy"])
            self.assertEqual(
                report["package"]["build_provenance"]["dependency_profile"],
                "windows-build",
            )

            manifest["build_provenance"]["binary_reproducibility_proven"] = True
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(
                PackageLifecycleError,
                "must not claim binary reproducibility",
            ):
                inspect_package(root)

    def test_package_root_through_symbolic_link_is_blocked(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = _create_package(base / "package")
            linked = base / "linked-package"
            try:
                os.symlink(root, linked, target_is_directory=True)
            except (NotImplementedError, OSError) as exc:
                self.skipTest(f"directory symlink unavailable: {exc}")
            with self.assertRaisesRegex(PackageLifecycleError, "symbolic-link"):
                inspect_package(linked)

    def test_package_health_json_is_written_without_changing_package(self):
        with tempfile.TemporaryDirectory() as directory:
            root = _create_package(Path(directory) / "package")
            before = {
                path.relative_to(root).as_posix(): path.read_bytes()
                for path in root.rglob("*")
                if path.is_file()
            }
            report = inspect_package(root)
            destination = Path(directory) / "exports" / "health"
            saved = write_package_health_json(report, destination)
            self.assertEqual(saved.suffix, ".json")
            self.assertEqual(
                json.loads(saved.read_text(encoding="utf-8"))["document_type"],
                "twilight-package-health-report",
            )
            after = {
                path.relative_to(root).as_posix(): path.read_bytes()
                for path in root.rglob("*")
                if path.is_file()
            }
            self.assertEqual(before, after)

    def test_local_zip_is_staged_and_verified_without_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            source = _create_package(base / "source")
            archive = base / "package.zip"
            with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as output:
                for path in source.rglob("*"):
                    if path.is_file():
                        output.write(
                            path,
                            f"Twilight-windows-x64/{path.relative_to(source).as_posix()}",
                        )
            destination = base / "stage"
            report = stage_package_archive(archive, destination)
            self.assertTrue(report["healthy"])
            self.assertFalse(report["staging"]["executed"])
            self.assertEqual(
                len(report["staging"]["archive_sha256"]),
                64,
            )
            self.assertTrue((destination / "Twilight" / "Twilight.exe").is_file())

    def test_stage_removes_its_new_destination_if_final_verification_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            source = _create_package(base / "source")
            archive = base / "package.zip"
            with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as output:
                for path in source.rglob("*"):
                    if path.is_file():
                        output.write(
                            path,
                            f"Twilight-windows-x64/{path.relative_to(source).as_posix()}",
                        )
            destination = base / "stage"
            with patch(
                "twilight.package_lifecycle.inspect_package",
                side_effect=[
                    {"healthy": True},
                    PackageLifecycleError("final inspection failed"),
                ],
            ):
                with self.assertRaisesRegex(
                    PackageLifecycleError,
                    "final inspection failed",
                ):
                    stage_package_archive(archive, destination)
            self.assertFalse(destination.exists())

    def test_zip_path_traversal_is_rejected_without_destination(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            source = _create_package(base / "source")
            archive = base / "unsafe.zip"
            with zipfile.ZipFile(archive, "w") as output:
                output.write(
                    source / "PACKAGE_MANIFEST.json",
                    "Bundle/PACKAGE_MANIFEST.json",
                )
                output.writestr("Bundle/../outside.txt", "blocked")
            destination = base / "stage"
            with self.assertRaisesRegex(PackageLifecycleError, "traversal"):
                stage_package_archive(archive, destination)
            self.assertFalse(destination.exists())
            self.assertFalse((base / "outside.txt").exists())

    def test_verified_update_preserves_workspace_and_retains_rollback_copy(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            installation = _create_package(base / "installed", version="0.1.0a53")
            (installation / "workspaces" / "incident.json").parent.mkdir()
            (installation / "workspaces" / "incident.json").write_text(
                '{"name":"preserve"}',
                encoding="utf-8",
            )
            source = _create_package(base / "source", version="0.1.0a54")
            result = install_verified_package(source, installation)
            self.assertTrue(result["healthy"])
            self.assertEqual(result["previous_version"], "0.1.0a53")
            self.assertEqual(result["installed_version"], "0.1.0a54")
            self.assertEqual(result["preserved_user_data"], ["workspaces"])
            self.assertEqual(
                (installation / "workspaces" / "incident.json").read_text(
                    encoding="utf-8"
                ),
                '{"name":"preserve"}',
            )
            self.assertTrue(Path(result["backup"]).is_dir())
            self.assertTrue(inspect_package(installation)["healthy"])

    def test_same_version_and_downgrade_are_blocked_before_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            installation = _create_package(base / "installed", version="0.1.0a54")
            same = _create_package(base / "same", version="0.1.0a54")
            older = _create_package(base / "older", version="0.1.0a53")
            original = (
                installation / "Twilight" / "Twilight.exe"
            ).read_bytes()
            with self.assertRaisesRegex(PackageLifecycleError, "already installed"):
                install_verified_package(same, installation)
            with self.assertRaisesRegex(PackageLifecycleError, "downgrade"):
                install_verified_package(older, installation)
            self.assertEqual(
                (installation / "Twilight" / "Twilight.exe").read_bytes(),
                original,
            )

    def test_version_order_handles_alpha_beta_rc_and_stable(self):
        self.assertLess(compare_versions("0.1.0a54", "0.1.0b1"), 0)
        self.assertLess(compare_versions("0.1.0b1", "0.1.0rc1"), 0)
        self.assertLess(compare_versions("0.1.0rc1", "0.1.0"), 0)
        self.assertGreater(compare_versions("0.1.1a1", "0.1.0"), 0)


if __name__ == "__main__":
    unittest.main()
