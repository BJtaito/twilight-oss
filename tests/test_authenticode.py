import hashlib
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from twilight.authenticode import (
    AUTHENTICODE_DOCUMENT_TYPE,
    CERT_E_UNTRUSTEDROOT,
    TRUST_E_BAD_DIGEST,
    TRUST_E_NOSIGNATURE,
    AuthenticodeTrustPolicy,
    AuthenticodeVerificationError,
    WinTrustObservation,
    WinTrustCatalogObservation,
    WinTrustSignatureObservation,
    online_authenticode_policy,
    verify_authenticode,
    write_authenticode_verification_json,
)
from twilight.evidence_schema import inspect_evidence_document


class AuthenticodeVerificationTests(unittest.TestCase):
    def _target(self, root: Path) -> Path:
        target = root / "sample.exe"
        target.write_bytes(b"MZ" + bytes(range(256)) * 4)
        return target

    def test_trusted_result_uses_verified_snapshot_and_offline_boundary(self):
        with tempfile.TemporaryDirectory() as directory:
            target = self._target(Path(directory))
            observed = {}

            def adapter(snapshot: Path) -> WinTrustObservation:
                observed["name"] = snapshot.name
                observed["bytes"] = snapshot.read_bytes()
                self.assertNotEqual(snapshot, target)
                return WinTrustObservation(True, 0, "trusted")

            result = verify_authenticode(
                target,
                approve_trust_verification=True,
                adapter=adapter,
            )

        expected = hashlib.sha256(observed["bytes"]).hexdigest()
        self.assertEqual(result["document_type"], AUTHENTICODE_DOCUMENT_TYPE)
        self.assertEqual(result["target"]["sha256"], expected)
        self.assertEqual(result["target"]["snapshot_sha256"], expected)
        self.assertEqual(observed["name"], "target.exe")
        self.assertEqual(result["verdict"]["status"], "trusted-offline")
        self.assertTrue(result["verdict"]["trusted"])
        self.assertTrue(result["verdict"]["signature_valid"])
        self.assertTrue(result["verdict"]["chain_trusted"])
        self.assertFalse(result["verdict"]["revocation_checked"])
        self.assertTrue(result["boundary"]["offline"])
        self.assertFalse(result["boundary"]["network_requested"])
        self.assertFalse(result["boundary"]["target_executed"])
        self.assertFalse(result["boundary"]["temporary_snapshot_retained"])
        self.assertFalse(result["approval"]["stored_for_replay"])
        self.assertEqual(len(result["policy"]["policy_digest"]), 64)

    def test_windows_statuses_remain_distinct_and_fail_closed(self):
        cases = (
            (TRUST_E_NOSIGNATURE, "unsigned", False, None),
            (TRUST_E_BAD_DIGEST, "invalid-signature", False, None),
            (CERT_E_UNTRUSTEDROOT, "untrusted", None, False),
            (0x80004005, "error", None, None),
        )
        with tempfile.TemporaryDirectory() as directory:
            target = self._target(Path(directory))
            for code, status, signature, chain in cases:
                with self.subTest(code=code):
                    result = verify_authenticode(
                        target,
                        approve_trust_verification=True,
                        adapter=lambda _path, code=code: WinTrustObservation(
                            True,
                            code,
                            "test status",
                        ),
                    )
                    self.assertEqual(result["verdict"]["status"], status)
                    self.assertIs(result["verdict"]["signature_valid"], signature)
                    self.assertIs(result["verdict"]["chain_trusted"], chain)
                    self.assertFalse(result["verdict"]["trusted"])
                    self.assertEqual(
                        result["adapter"]["status_code"],
                        f"0x{code:08x}",
                    )

    def test_online_revocation_requires_separate_network_approval(self):
        with tempfile.TemporaryDirectory() as directory:
            target = self._target(Path(directory))
            with self.assertRaisesRegex(
                AuthenticodeVerificationError,
                "fresh network approval",
            ):
                verify_authenticode(
                    target,
                    approve_trust_verification=True,
                    policy=online_authenticode_policy(),
                    adapter=lambda _path: WinTrustObservation(
                        True,
                        0,
                        "not reached",
                        revocation_checked=True,
                        network_requested=True,
                    ),
                )

    def test_online_revocation_is_distinct_and_schema_valid(self):
        with tempfile.TemporaryDirectory() as directory:
            target = self._target(Path(directory))
            result = verify_authenticode(
                target,
                approve_trust_verification=True,
                approve_network_access=True,
                policy=online_authenticode_policy(),
                adapter=lambda _path: WinTrustObservation(
                    True,
                    0,
                    "trusted with current revocation policy",
                    revocation_checked=True,
                    network_requested=True,
                ),
            )

        self.assertEqual(result["schema_version"], "1.6")
        self.assertEqual(result["verdict"]["status"], "trusted-current")
        self.assertTrue(result["verdict"]["trusted"])
        self.assertTrue(result["verdict"]["revocation_checked"])
        self.assertTrue(result["approval"]["network_required"])
        self.assertTrue(result["approval"]["network_approved_for_this_run"])
        self.assertFalse(result["approval"]["stored_for_replay"])
        self.assertFalse(result["boundary"]["offline"])
        self.assertTrue(result["boundary"]["network_requested"])
        self.assertTrue(result["boundary"]["revocation_good_claimed"])
        self.assertTrue(
            inspect_evidence_document(result)["compatibility"]["compatible"]
        )

    def test_adapter_cannot_claim_online_revocation_under_offline_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            target = self._target(Path(directory))
            with self.assertRaisesRegex(
                AuthenticodeVerificationError,
                "revocation state",
            ):
                verify_authenticode(
                    target,
                    approve_trust_verification=True,
                    adapter=lambda _path: WinTrustObservation(
                        True,
                        0,
                        "mismatched mode",
                        revocation_checked=True,
                        network_requested=True,
                    ),
                )

    def test_unavailable_adapter_does_not_claim_unsigned_or_untrusted(self):
        with tempfile.TemporaryDirectory() as directory:
            target = self._target(Path(directory))
            result = verify_authenticode(
                target,
                approve_trust_verification=True,
                adapter=lambda _path: WinTrustObservation(
                    False,
                    None,
                    "not Windows",
                ),
            )
        self.assertEqual(result["verdict"]["status"], "unavailable")
        self.assertIsNone(result["verdict"]["signature_valid"])
        self.assertIsNone(result["verdict"]["chain_trusted"])
        self.assertEqual(result["adapter"]["status_code"], "")

    def test_adapter_publisher_identity_is_bounded_and_explicit(self):
        with tempfile.TemporaryDirectory() as directory:
            target = self._target(Path(directory))
            result = verify_authenticode(
                target,
                approve_trust_verification=True,
                adapter=lambda _path: WinTrustObservation(
                    True,
                    0,
                    "trusted with signer identity",
                    signer_certificate_sha256="a" * 64,
                    signer_certificate_bytes=1_024,
                    signer_subject="CN=TWILIGHT Test Publisher",
                    timestamp_present=True,
                    timestamp_signer_count=1,
                ),
            )
        self.assertEqual(result["schema_version"], "1.6")
        self.assertTrue(
            result["verdict"]["publisher_identity_extracted"]
        )
        self.assertEqual(
            result["signer"]["leaf_certificate_sha256"],
            "a" * 64,
        )
        self.assertEqual(result["signer"]["leaf_certificate_bytes"], 1_024)
        self.assertTrue(result["signer"]["timestamp_present"])
        self.assertEqual(result["signer"]["timestamp_signer_count"], 1)
        self.assertTrue(
            inspect_evidence_document(result)["compatibility"]["compatible"]
        )

        with tempfile.TemporaryDirectory() as directory:
            target = self._target(Path(directory))
            with self.assertRaisesRegex(
                AuthenticodeVerificationError,
                "invalid signer certificate",
            ):
                verify_authenticode(
                    target,
                    approve_trust_verification=True,
                    adapter=lambda _path: WinTrustObservation(
                        True,
                        0,
                        "invalid identity",
                        signer_certificate_sha256="not-a-digest",
                        signer_certificate_bytes=1_024,
                        signer_subject="CN=Invalid",
                    ),
                )

    def test_timestamp_authority_and_nested_signatures_are_bounded(self):
        primary = WinTrustSignatureObservation(
            index=0,
            status_code=0,
            signer_certificate_sha256="a" * 64,
            signer_certificate_bytes=1_024,
            signer_subject="CN=TWILIGHT Test Publisher",
            timestamp_certificate_sha256="b" * 64,
            timestamp_certificate_bytes=2_048,
            timestamp_subject="CN=TWILIGHT Test TSA",
            timestamp_signer_count=1,
        )
        secondary = WinTrustSignatureObservation(
            index=1,
            status_code=CERT_E_UNTRUSTEDROOT,
            signer_certificate_sha256="c" * 64,
            signer_certificate_bytes=1_536,
            signer_subject="CN=Legacy Co-Signer",
        )
        with tempfile.TemporaryDirectory() as directory:
            target = self._target(Path(directory))
            result = verify_authenticode(
                target,
                approve_trust_verification=True,
                adapter=lambda _path: WinTrustObservation(
                    True,
                    0,
                    "trusted primary with enumerated nested signature",
                    signer_certificate_sha256="a" * 64,
                    signer_certificate_bytes=1_024,
                    signer_subject="CN=TWILIGHT Test Publisher",
                    timestamp_present=True,
                    timestamp_signer_count=1,
                    timestamp_certificate_sha256="b" * 64,
                    timestamp_certificate_bytes=2_048,
                    timestamp_subject="CN=TWILIGHT Test TSA",
                    secondary_signature_count=1,
                    signatures=(primary, secondary),
                ),
            )

        self.assertEqual(
            result["signer"]["timestamp_leaf_certificate_sha256"],
            "b" * 64,
        )
        self.assertEqual(result["signer"]["timestamp_subject"], "CN=TWILIGHT Test TSA")
        self.assertEqual(result["signature_inventory"]["total_count"], 2)
        self.assertTrue(result["signature_inventory"]["all_indices_verified"])
        self.assertFalse(
            result["signature_inventory"]["signatures"][1]["trusted"]
        )
        self.assertTrue(result["boundary"]["nested_signatures_enumerated"])
        self.assertTrue(
            result["boundary"]["timestamp_authority_identity_extracted"]
        )
        self.assertTrue(
            inspect_evidence_document(result)["compatibility"]["compatible"]
        )

    def test_signature_inventory_rejects_missing_or_reordered_indices(self):
        row = WinTrustSignatureObservation(
            index=1,
            status_code=0,
            signer_certificate_sha256="a" * 64,
            signer_certificate_bytes=1_024,
            signer_subject="CN=Wrong Index",
        )
        with tempfile.TemporaryDirectory() as directory:
            target = self._target(Path(directory))
            with self.assertRaisesRegex(
                AuthenticodeVerificationError,
                "incomplete signature inventory|non-canonical",
            ):
                verify_authenticode(
                    target,
                    approve_trust_verification=True,
                    adapter=lambda _path: WinTrustObservation(
                        True,
                        0,
                        "bad inventory",
                        secondary_signature_count=0,
                        signatures=(row,),
                    ),
                )

    def test_adapter_rejects_partial_identity_and_timestamp_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            target = self._target(Path(directory))
            with self.assertRaisesRegex(
                AuthenticodeVerificationError,
                "incomplete signer identity",
            ):
                verify_authenticode(
                    target,
                    approve_trust_verification=True,
                    adapter=lambda _path: WinTrustObservation(
                        True,
                        0,
                        "partial identity",
                        signer_certificate_sha256="a" * 64,
                    ),
                )
            with self.assertRaisesRegex(
                AuthenticodeVerificationError,
                "inconsistent timestamp state",
            ):
                verify_authenticode(
                    target,
                    approve_trust_verification=True,
                    adapter=lambda _path: WinTrustObservation(
                        True,
                        0,
                        "partial timestamp",
                        timestamp_present=True,
                        timestamp_signer_count=0,
                    ),
                )

    def test_fresh_approval_regular_file_and_size_are_required(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = self._target(root)
            with self.assertRaisesRegex(
                AuthenticodeVerificationError,
                "fresh approval",
            ):
                verify_authenticode(
                    target,
                    approve_trust_verification=False,
                    adapter=lambda _path: WinTrustObservation(True, 0, ""),
                )
            empty = root / "empty.exe"
            empty.write_bytes(b"")
            with self.assertRaisesRegex(
                AuthenticodeVerificationError,
                "between 1 byte",
            ):
                verify_authenticode(
                    empty,
                    approve_trust_verification=True,
                    adapter=lambda _path: WinTrustObservation(True, 0, ""),
                )

    def test_symbolic_link_is_rejected_before_adapter_call(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = self._target(root)
            link = root / "link.exe"
            try:
                link.symlink_to(target)
            except OSError:
                self.skipTest("symbolic links are unavailable")
            with self.assertRaisesRegex(
                AuthenticodeVerificationError,
                "symbolic-link",
            ):
                verify_authenticode(
                    link,
                    approve_trust_verification=True,
                    adapter=lambda _path: self.fail("adapter must not run"),
                )

    def test_snapshot_tampering_is_detected_after_adapter_returns(self):
        with tempfile.TemporaryDirectory() as directory:
            target = self._target(Path(directory))

            def adapter(snapshot: Path) -> WinTrustObservation:
                snapshot.chmod(stat.S_IREAD | stat.S_IWRITE)
                snapshot.write_bytes(b"changed")
                return WinTrustObservation(True, 0, "trusted")

            with self.assertRaisesRegex(
                AuthenticodeVerificationError,
                "snapshot changed",
            ):
                verify_authenticode(
                    target,
                    approve_trust_verification=True,
                    adapter=adapter,
                )

    def test_source_identity_change_during_copy_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            target = self._target(Path(directory))
            from twilight import authenticode

            original = authenticode._copy_and_hash

            def mutate(source: Path, destination: Path):
                result = original(source, destination)
                source.write_bytes(source.read_bytes() + b"x")
                return result

            with patch(
                "twilight.authenticode._copy_and_hash",
                side_effect=mutate,
            ):
                with self.assertRaisesRegex(
                    AuthenticodeVerificationError,
                    "source changed",
                ):
                    verify_authenticode(
                        target,
                        approve_trust_verification=True,
                        adapter=lambda _path: WinTrustObservation(True, 0, ""),
                    )

    def test_document_matches_evidence_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            target = self._target(Path(directory))
            document = verify_authenticode(
                target,
                approve_trust_verification=True,
                adapter=lambda _path: WinTrustObservation(
                    True,
                    TRUST_E_NOSIGNATURE,
                    "unsigned",
                ),
            )
        report = inspect_evidence_document(document)
        self.assertEqual(
            report["detected"]["family"],
            "authenticode-verification",
        )
        self.assertTrue(report["compatibility"]["compatible"])

    def test_schema_1_1_signer_document_remains_read_compatible(self):
        with tempfile.TemporaryDirectory() as directory:
            target = self._target(Path(directory))
            document = verify_authenticode(
                target,
                approve_trust_verification=True,
                adapter=lambda _path: WinTrustObservation(
                    True,
                    TRUST_E_NOSIGNATURE,
                    "unsigned",
                ),
            )
        document["schema_version"] = "1.1"
        document["policy"] = AuthenticodeTrustPolicy(
            signature_scope="embedded Authenticode signature"
        ).to_dict()
        document.pop("signature")
        document["signer"].pop("leaf_certificate_bytes")
        document["signer"].pop("timestamp_signer_count")
        report = inspect_evidence_document(document)
        self.assertTrue(report["compatibility"]["compatible"])
        self.assertEqual(
            report["compatibility"]["status"],
            "backward_compatible",
        )

    def test_schema_1_2_document_remains_read_compatible(self):
        with tempfile.TemporaryDirectory() as directory:
            target = self._target(Path(directory))
            document = verify_authenticode(
                target,
                approve_trust_verification=True,
                adapter=lambda _path: WinTrustObservation(
                    True,
                    TRUST_E_NOSIGNATURE,
                    "unsigned",
                ),
            )
        document["schema_version"] = "1.2"
        document["policy"] = AuthenticodeTrustPolicy(
            signature_scope="embedded Authenticode signature"
        ).to_dict()
        document.pop("signature")
        document.pop("signature_inventory")
        document["signer"].pop("timestamp_leaf_certificate_sha256")
        document["signer"].pop("timestamp_leaf_certificate_bytes")
        document["signer"].pop("timestamp_subject")
        document["boundary"].pop("nested_signatures_enumerated")
        document["boundary"].pop("timestamp_authority_identity_extracted")
        report = inspect_evidence_document(document)
        self.assertTrue(report["compatibility"]["compatible"])
        self.assertEqual(
            report["compatibility"]["status"],
            "backward_compatible",
        )

    def test_schema_1_3_document_remains_read_compatible(self):
        with tempfile.TemporaryDirectory() as directory:
            target = self._target(Path(directory))
            document = verify_authenticode(
                target,
                approve_trust_verification=True,
                adapter=lambda _path: WinTrustObservation(
                    True,
                    TRUST_E_NOSIGNATURE,
                    "unsigned",
                ),
            )
        document["schema_version"] = "1.3"
        document["policy"] = AuthenticodeTrustPolicy(
            signature_scope="embedded Authenticode signature"
        ).to_dict()
        document.pop("signature")
        report = inspect_evidence_document(document)
        self.assertTrue(report["compatibility"]["compatible"])
        self.assertEqual(
            report["compatibility"]["status"],
            "backward_compatible",
        )

    def test_schema_1_4_document_remains_read_compatible(self):
        with tempfile.TemporaryDirectory() as directory:
            target = self._target(Path(directory))
            document = verify_authenticode(
                target,
                approve_trust_verification=True,
                adapter=lambda _path: WinTrustObservation(
                    True,
                    TRUST_E_NOSIGNATURE,
                    "unsigned",
                ),
            )
        document["schema_version"] = "1.4"
        document.pop("catalog_inventory")
        document["boundary"].pop("catalog_candidates_enumerated")
        report = inspect_evidence_document(document)
        self.assertTrue(report["compatibility"]["compatible"])
        self.assertEqual(
            report["compatibility"]["status"],
            "backward_compatible",
        )

    def test_schema_1_5_document_remains_read_compatible(self):
        with tempfile.TemporaryDirectory() as directory:
            target = self._target(Path(directory))
            document = verify_authenticode(
                target,
                approve_trust_verification=True,
                adapter=lambda _path: WinTrustObservation(
                    True,
                    TRUST_E_NOSIGNATURE,
                    "unsigned",
                ),
            )
        document["schema_version"] = "1.5"
        document["approval"].pop("network_required")
        document["approval"].pop("network_approved_for_this_run")
        report = inspect_evidence_document(document)
        self.assertTrue(report["compatibility"]["compatible"])
        self.assertEqual(
            report["compatibility"]["status"],
            "backward_compatible",
        )

    def test_current_contract_rejects_partial_signer_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            target = self._target(Path(directory))
            document = verify_authenticode(
                target,
                approve_trust_verification=True,
                adapter=lambda _path: WinTrustObservation(
                    True,
                    0,
                    "trusted signer",
                    signer_certificate_sha256="a" * 64,
                    signer_certificate_bytes=1_024,
                    signer_subject="CN=TWILIGHT Test Publisher",
                    timestamp_present=False,
                    timestamp_signer_count=0,
                ),
            )
        document["signer"]["leaf_certificate_bytes"] = None
        document["signer"]["timestamp_signer_count"] = 1
        report = inspect_evidence_document(document)
        codes = {item["code"] for item in report["checks"]}
        self.assertFalse(report["compatibility"]["compatible"])
        self.assertIn("authenticode_signer_identity_partial", codes)
        self.assertIn("authenticode_timestamp_evidence_inconsistent", codes)

    def test_writer_only_replaces_current_authenticode_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = self._target(root)
            document = verify_authenticode(
                target,
                approve_trust_verification=True,
                adapter=lambda _path: WinTrustObservation(
                    True,
                    TRUST_E_NOSIGNATURE,
                    "unsigned",
                ),
            )
            destination = root / "verification.json"
            first = write_authenticode_verification_json(
                document,
                destination,
            )
            second = write_authenticode_verification_json(
                document,
                destination,
            )
            unrelated = root / "unrelated.json"
            unrelated.write_text('{"keep": true}', encoding="utf-8")
            with self.assertRaisesRegex(
                AuthenticodeVerificationError,
                "not a current",
            ):
                write_authenticode_verification_json(document, unrelated)
            unrelated_text = unrelated.read_text(encoding="utf-8")

        self.assertEqual(first, second)
        self.assertTrue(first.is_absolute())
        self.assertEqual(unrelated_text, '{"keep": true}')

    def test_catalog_signature_source_is_explicit_and_bounded(self):
        with tempfile.TemporaryDirectory() as directory:
            target = self._target(Path(directory))
            result = verify_authenticode(
                target,
                approve_trust_verification=True,
                adapter=lambda _path: WinTrustObservation(
                    True,
                    0,
                    "trusted local catalog member",
                    signer_certificate_sha256="a" * 64,
                    signer_certificate_bytes=1_024,
                    signer_subject="CN=Windows Catalog Publisher",
                    timestamp_present=False,
                    timestamp_signer_count=0,
                    signature_source="catalog",
                    catalog_lookup_performed=True,
                    catalog_hash_algorithm="SHA256",
                    catalog_member_tag="b" * 64,
                ),
            )

        self.assertEqual(result["signature"]["source"], "catalog")
        self.assertTrue(result["signature"]["catalog_lookup_performed"])
        self.assertTrue(result["signature"]["catalog_match_found"])
        self.assertEqual(result["signature"]["catalog_hash_algorithm"], "SHA256")
        self.assertTrue(result["boundary"]["catalog_signature_checked"])
        self.assertFalse(result["signature_inventory"]["supported"])

    def test_unsigned_legacy_adapter_defaults_to_no_signature_source(self):
        with tempfile.TemporaryDirectory() as directory:
            target = self._target(Path(directory))
            result = verify_authenticode(
                target,
                approve_trust_verification=True,
                adapter=lambda _path: WinTrustObservation(
                    True,
                    TRUST_E_NOSIGNATURE,
                    "unsigned",
                ),
            )

        self.assertEqual(result["signature"]["source"], "none")
        self.assertFalse(result["signature"]["catalog_lookup_performed"])
        self.assertFalse(result["boundary"]["catalog_signature_checked"])

    def test_catalog_source_requires_complete_member_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            target = self._target(Path(directory))
            with self.assertRaisesRegex(
                AuthenticodeVerificationError,
                "invalid catalog member evidence",
            ):
                verify_authenticode(
                    target,
                    approve_trust_verification=True,
                    adapter=lambda _path: WinTrustObservation(
                        True,
                        0,
                        "incomplete catalog evidence",
                        signature_source="catalog",
                        catalog_lookup_performed=True,
                        catalog_hash_algorithm="SHA256",
                    ),
                )

    def test_catalog_inventory_is_bounded_verified_and_selects_trusted_row(self):
        with tempfile.TemporaryDirectory() as directory:
            target = self._target(Path(directory))
            result = verify_authenticode(
                target,
                approve_trust_verification=True,
                adapter=lambda _path: WinTrustObservation(
                    True,
                    0,
                    "selected trusted catalog",
                    signer_certificate_sha256="c" * 64,
                    signer_certificate_bytes=2_048,
                    signer_subject="CN=Selected Catalog Publisher",
                    timestamp_present=False,
                    timestamp_signer_count=0,
                    signature_source="catalog",
                    catalog_lookup_performed=True,
                    catalog_hash_algorithm="SHA256",
                    catalog_member_tag="d" * 64,
                    catalog_selected_index=1,
                    catalog_inventory_truncated=False,
                    catalogs=(
                        WinTrustCatalogObservation(
                            index=0,
                            status_code=CERT_E_UNTRUSTEDROOT,
                            signer_certificate_sha256="b" * 64,
                            signer_certificate_bytes=1_024,
                            signer_subject="CN=Untrusted Catalog Publisher",
                        ),
                        WinTrustCatalogObservation(
                            index=1,
                            status_code=0,
                            signer_certificate_sha256="c" * 64,
                            signer_certificate_bytes=2_048,
                            signer_subject="CN=Selected Catalog Publisher",
                        ),
                    ),
                ),
            )

        inventory = result["catalog_inventory"]
        self.assertTrue(inventory["supported"])
        self.assertEqual(inventory["candidate_count"], 2)
        self.assertEqual(inventory["selected_index"], 1)
        self.assertFalse(inventory["truncated"])
        self.assertTrue(inventory["all_candidates_verified"])
        self.assertFalse(inventory["candidates"][0]["trusted"])
        self.assertTrue(inventory["candidates"][1]["trusted"])
        self.assertTrue(result["boundary"]["catalog_candidates_enumerated"])

    def test_truncated_catalog_inventory_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            target = self._target(Path(directory))
            result = verify_authenticode(
                target,
                approve_trust_verification=True,
                adapter=lambda _path: WinTrustObservation(
                    True,
                    0,
                    "truncated catalog inventory",
                    signer_certificate_sha256="c" * 64,
                    signer_certificate_bytes=2_048,
                    signer_subject="CN=Catalog Publisher",
                    timestamp_present=False,
                    timestamp_signer_count=0,
                    signature_source="catalog",
                    catalog_lookup_performed=True,
                    catalog_hash_algorithm="SHA256",
                    catalog_member_tag="d" * 64,
                    catalog_selected_index=0,
                    catalog_inventory_truncated=True,
                    catalogs=(
                        WinTrustCatalogObservation(
                            index=0,
                            status_code=0,
                            signer_certificate_sha256="c" * 64,
                            signer_certificate_bytes=2_048,
                            signer_subject="CN=Catalog Publisher",
                        ),
                    ),
                ),
            )

        self.assertEqual(
            result["verdict"]["status"],
            "catalog-inventory-incomplete",
        )
        self.assertFalse(result["verdict"]["trusted"])
        self.assertTrue(result["catalog_inventory"]["truncated"])
        self.assertFalse(result["catalog_inventory"]["all_candidates_verified"])

    def test_contract_and_writer_reject_tampered_boundary_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = self._target(root)
            document = verify_authenticode(
                target,
                approve_trust_verification=True,
                adapter=lambda _path: WinTrustObservation(
                    True,
                    0,
                    "trusted",
                ),
            )
            document["target"]["snapshot_sha256"] = "0" * 64
            document["approval"]["stored_for_replay"] = True
            document["verdict"]["revocation_checked"] = True
            document["boundary"]["network_requested"] = True
            report = inspect_evidence_document(document)

            self.assertFalse(report["compatibility"]["compatible"])
            with self.assertRaisesRegex(
                AuthenticodeVerificationError,
                "report is invalid",
            ):
                write_authenticode_verification_json(
                    document,
                    root / "tampered.json",
                )


if __name__ == "__main__":
    unittest.main()
