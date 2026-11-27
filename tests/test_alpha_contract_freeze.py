import json
from pathlib import Path
import unittest

from twilight import __version__
from twilight.authenticode import (
    AUTHENTICODE_ONLINE_POLICY_ID,
    AUTHENTICODE_POLICY_ID,
    AUTHENTICODE_SCHEMA_VERSION,
)
from twilight.evidence_schema import inspect_evidence_document, schema_manifest
from twilight.package_lifecycle import PACKAGE_HEALTH_SCHEMA
from twilight.package_trust import (
    PACKAGE_TRUST_POLICY_SCHEMA,
    build_release_trust_policy,
)
from twilight.updates import (
    SUPPORTED_UPDATE_CHECK_SCHEMAS,
    SUPPORTED_UPDATE_STAGE_SCHEMAS,
    UPDATE_CHECK_SCHEMA_VERSION,
    UPDATE_STAGE_SCHEMA_VERSION,
)


class AlphaContractFreezeTests(unittest.TestCase):
    def test_alpha_freeze_matches_runtime_contracts(self):
        repository = Path(__file__).parents[1]
        freeze = json.loads(
            (repository / "schemas" / "alpha-contract-freeze.json").read_text(
                encoding="utf-8"
            )
        )
        contracts = freeze["contracts"]

        self.assertRegex(__version__, r"^0\.2\.0b\d+$")
        self.assertEqual(freeze["twilight_version"], "0.1.0a80")
        self.assertEqual(freeze["status"], "alpha-complete")
        self.assertEqual(
            freeze["completed_workflows"],
            [f"a{number}" for number in range(73, 81)],
        )
        self.assertEqual(
            contracts["authenticode-verification"]["current_version"],
            AUTHENTICODE_SCHEMA_VERSION,
        )
        self.assertEqual(
            contracts["authenticode-verification"]["offline_policy_id"],
            AUTHENTICODE_POLICY_ID,
        )
        self.assertEqual(
            contracts["authenticode-verification"]["online_policy_id"],
            AUTHENTICODE_ONLINE_POLICY_ID,
        )
        self.assertEqual(
            contracts["package-trust-policy"]["current_version"],
            PACKAGE_TRUST_POLICY_SCHEMA,
        )
        self.assertEqual(
            contracts["package-health-report"]["current_version"],
            PACKAGE_HEALTH_SCHEMA,
        )
        self.assertEqual(
            contracts["update-check"]["current_version"],
            UPDATE_CHECK_SCHEMA_VERSION,
        )
        self.assertEqual(
            contracts["update-stage"]["current_version"],
            UPDATE_STAGE_SCHEMA_VERSION,
        )
        self.assertEqual(
            set(contracts["update-check"]["supported_versions"]),
            set(SUPPORTED_UPDATE_CHECK_SCHEMAS),
        )
        self.assertEqual(
            set(contracts["update-stage"]["supported_versions"]),
            set(SUPPORTED_UPDATE_STAGE_SCHEMAS),
        )

        release_policy = build_release_trust_policy(
            package_id="Twilight-alpha-freeze",
            manifest_inventory_sha256="a" * 64,
            publisher_subject="CN=TWILIGHT Alpha Freeze",
            publisher_certificate_sha256="b" * 64,
            timestamp_authority_subject="CN=TWILIGHT Alpha TSA",
            timestamp_authority_certificate_sha256="c" * 64,
            required_paths=["Twilight/Twilight.exe"],
        )
        self.assertEqual(
            contracts["package-trust-policy"]["release_policy_id"],
            release_policy["policy_id"],
        )
        self.assertTrue(
            all(value is False for value in freeze["approval_boundary"].values())
        )
        self.assertTrue(
            inspect_evidence_document(freeze)["compatibility"]["compatible"]
        )
        self.assertIn(
            "alpha-contract-freeze",
            {row["family"] for row in schema_manifest()["contracts"]},
        )


if __name__ == "__main__":
    unittest.main()
