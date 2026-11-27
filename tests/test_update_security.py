import copy
import hashlib
import json
import os
import tempfile
import unittest
import urllib.error
import urllib.request
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import twilight.updates as updates_module
from twilight.evidence_schema import inspect_evidence_document
from twilight.updates import (
    GitHubUpdateClient,
    UPDATE_RELEASES_API,
    UpdateAsset,
    UpdateDiscovery,
    UpdateError,
    UpdateRelease,
    _UpdateRedirectHandler,
    check_for_updates,
    stage_latest_update,
    validate_update_document,
    write_update_json,
)


def _asset(name: str, payload: bytes, tag: str = "v0.1.0a73") -> dict:
    asset_id = 731 if name.endswith(".zip") else 732
    return {
        "id": asset_id,
        "name": name,
        "state": "uploaded",
        "size": len(payload),
        "digest": f"sha256:{hashlib.sha256(payload).hexdigest()}",
        "url": (
            "https://api.github.com/repos/BJtaito/twilight-oss/releases/"
            f"assets/{asset_id}"
        ),
        "browser_download_url": (
            f"https://github.com/BJtaito/twilight-oss/releases/download/"
            f"{tag}/{name}"
        ),
    }


def _release_document(version: str = "0.1.0a73") -> dict:
    package_name = f"Twilight-windows-x64-{version}.zip"
    digest_name = f"{package_name}.trust-policy.sha256"
    return {
        "id": 73,
        "tag_name": f"v{version}",
        "draft": False,
        "prerelease": "a" in version or "b" in version or "rc" in version,
        "published_at": "2026-08-05T00:00:00Z",
        "assets": [
            _asset(package_name, b"package", f"v{version}"),
            _asset(
                digest_name,
                ("a" * 64 + "  PACKAGE_TRUST_POLICY.json\n").encode("ascii"),
                f"v{version}",
            ),
        ],
    }


class _Response:
    def __init__(self, payload: bytes, url: str = UPDATE_RELEASES_API):
        self.payload = payload
        self.url = url

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, limit: int = -1) -> bytes:
        return self.payload if limit < 0 else self.payload[:limit]

    def geturl(self) -> str:
        return self.url


class _Opener:
    def __init__(self, document: object):
        self.document = document

    def open(self, request, timeout=None):
        del timeout
        self.last_request = request
        return _Response(
            json.dumps(self.document).encode("utf-8"),
            request.full_url,
        )


def _selected_release(version: str = "0.1.0a73") -> UpdateRelease:
    package_name = f"Twilight-windows-x64-{version}.zip"
    digest_name = f"{package_name}.trust-policy.sha256"
    return UpdateRelease(
        release_id=73,
        tag=f"v{version}",
        version=version,
        prerelease=True,
        published_at="2026-08-05T00:00:00Z",
        package=UpdateAsset(
            package_name,
            "https://api.github.com/repos/BJtaito/twilight-oss/releases/assets/731",
            (
                "https://github.com/BJtaito/twilight-oss/releases/download/"
                f"v{version}/{package_name}"
            ),
            7,
            hashlib.sha256(b"package").hexdigest(),
        ),
        trust_digest=UpdateAsset(
            digest_name,
            "https://api.github.com/repos/BJtaito/twilight-oss/releases/assets/732",
            (
                "https://github.com/BJtaito/twilight-oss/releases/download/"
                f"v{version}/{digest_name}"
            ),
            100,
            "b" * 64,
        ),
    )


class _StageClient:
    def __init__(self, *, trust_digest: str = "a" * 64):
        self.release = _selected_release()
        self.trust_digest = trust_digest
        self.download_calls = 0

    def discover(self, current_version, *, include_prerelease=None):
        del current_version, include_prerelease
        return UpdateDiscovery(self.release, self.release.version, 1, True)

    def read_trust_policy_digest(self, asset):
        self.asserted_asset = asset
        return self.trust_digest

    def download_package(self, asset, destination):
        self.download_calls += 1
        destination.write_bytes(b"package")
        return asset.sha256, asset.size


class UpdateTests(unittest.TestCase):
    def test_check_requires_fresh_network_approval_without_calling_client(self):
        client = _StageClient()
        with patch.object(client, "discover") as discover:
            document = check_for_updates(
                "0.1.0a72",
                approve_network=False,
                client=client,
            )
        self.assertEqual(document["status"], "blocked")
        self.assertFalse(document["approval"]["network_approved_for_this_run"])
        self.assertFalse(document["boundary"]["network_requested"])
        discover.assert_not_called()
        validate_update_document(document)

    def test_discovery_selects_newer_prerelease_and_exact_assets(self):
        client = GitHubUpdateClient(
            opener=_Opener([_release_document()]),
            token="fixture",
        )
        discovery = client.discover("0.1.0a72")
        self.assertEqual(discovery.latest_version, "0.1.0a73")
        self.assertEqual(discovery.release.version, "0.1.0a73")
        self.assertEqual(
            discovery.release.package.name,
            "Twilight-windows-x64-0.1.0a73.zip",
        )
        self.assertEqual(discovery.release_count, 1)

        document = check_for_updates(
            "0.1.0a72",
            approve_network=True,
            client=client,
        )
        self.assertEqual(document["status"], "update-available")
        validate_update_document(document)

    def test_stable_channel_excludes_prerelease_by_default(self):
        client = GitHubUpdateClient(
            opener=_Opener([_release_document()]),
            token="fixture",
        )
        discovery = client.discover("0.1.0")
        self.assertIsNone(discovery.release)
        self.assertIsNone(discovery.latest_version)

    def test_explicit_stable_channel_is_recorded_for_prerelease_client(self):
        client = GitHubUpdateClient(
            opener=_Opener([_release_document()]),
            token="fixture",
        )
        document = check_for_updates(
            "0.1.0a72",
            approve_network=True,
            include_prerelease=False,
            client=client,
        )
        self.assertEqual(document["channel"], "stable")
        validate_update_document(document)

    def test_private_feed_token_is_ephemeral_header_only(self):
        opener = _Opener([_release_document()])
        client = GitHubUpdateClient(opener=opener, token="github_pat_fixture")
        discovery = client.discover("0.1.0a72")
        self.assertTrue(discovery.authenticated)
        self.assertEqual(
            opener.last_request.get_header("Authorization"),
            "Bearer github_pat_fixture",
        )
        document = check_for_updates(
            "0.1.0a72",
            approve_network=True,
            client=client,
        )
        serialized = json.dumps(document)
        self.assertTrue(document["feed"]["authenticated"])
        self.assertNotIn("github_pat_fixture", serialized)
        self.assertFalse(document["boundary"]["credentials_stored"])

    @unittest.skipUnless(updates_module.UPDATE_FEED_REQUIRES_TOKEN, "public feed allows anonymous checks")
    def test_approved_private_feed_fails_before_network_without_token(self):
        with patch.dict(os.environ, {}, clear=True), self.assertRaisesRegex(
            UpdateError,
            "TWILIGHT_GITHUB_TOKEN",
        ):
            check_for_updates("0.1.0a72", approve_network=True)

    def test_public_feed_checks_anonymously_and_still_validates_a_given_token(self):
        with patch.object(updates_module, "UPDATE_FEED_REQUIRES_TOKEN", False), patch.dict(os.environ, {}, clear=True):
            opener = _Opener([_release_document()])
            discovery = GitHubUpdateClient(opener=opener).discover("0.1.0a72")
            self.assertFalse(discovery.authenticated)
            self.assertIsNone(opener.last_request.get_header("Authorization"))
            with self.assertRaisesRegex(UpdateError, "invalid format"):
                GitHubUpdateClient(opener=_Opener([]), token="bad token")

    def test_public_feed_http_error_links_to_releases_without_asking_for_token(self):
        opener = _Opener([])
        unavailable = urllib.error.HTTPError(UPDATE_RELEASES_API, 403, "Forbidden", None, None)
        with (
            patch.object(updates_module, "UPDATE_FEED_REQUIRES_TOKEN", False),
            patch.dict(os.environ, {}, clear=True),
            patch.object(opener, "open", side_effect=unavailable) as open_release,
            self.assertRaisesRegex(UpdateError, r"public TWILIGHT update feed \(HTTP 403\)") as error,
        ):
            GitHubUpdateClient(opener=opener).discover("0.1.0a72")

        self.assertIn(updates_module.UPDATE_RELEASES_URL, str(error.exception))
        self.assertNotIn("TWILIGHT_GITHUB_TOKEN", str(error.exception))
        self.assertIsNone(open_release.call_args.args[0].get_header("Authorization"))

    def test_private_token_is_removed_before_signed_cdn_redirect(self):
        request = urllib.request.Request(
            "https://api.github.com/repos/BJtaito/twilight-oss/releases/assets/731",
            headers={"Authorization": "Bearer secret"},
        )
        redirected = _UpdateRedirectHandler().redirect_request(
            request,
            None,
            302,
            "Found",
            {},
            "https://release-assets.githubusercontent.com/private/package.zip?sig=x",
        )
        self.assertIsNotNone(redirected)
        self.assertIsNone(redirected.get_header("Authorization"))

    def test_discovery_rejects_duplicate_versions_and_wrong_asset_path(self):
        release = _release_document()
        with self.assertRaisesRegex(UpdateError, "duplicate"):
            GitHubUpdateClient(
                opener=_Opener([release, copy.deepcopy(release)]),
                token="fixture",
            ).discover("0.1.0a72")

        release["assets"][0]["browser_download_url"] = (
            "https://github.com/other/project/releases/download/"
            "v0.1.0a73/Twilight-windows-x64-0.1.0a73.zip"
        )
        with self.assertRaisesRegex(UpdateError, "exact TWILIGHT release path"):
            GitHubUpdateClient(
                opener=_Opener([release]),
                token="fixture",
            ).discover(
                "0.1.0a72"
            )

    def test_discovery_rejects_unbounded_asset_inventory(self):
        release = _release_document()
        release["assets"].extend(
            {"name": f"extra-{index}"}
            for index in range(100)
        )
        with self.assertRaisesRegex(UpdateError, "asset limit"):
            GitHubUpdateClient(
                opener=_Opener([release]),
                token="fixture",
            ).discover("0.1.0a72")

    def test_stage_requires_all_approvals_before_network_or_filesystem(self):
        client = _StageClient()
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "stage"
            document = stage_latest_update(
                "0.1.0a72",
                destination,
                approve_network=True,
                approve_download=False,
                approve_package_trust=True,
                approve_package_revocation_network=True,
                expected_trust_policy_sha256="a" * 64,
                expected_release_metadata_sha256=(
                    client.release.to_document()["release_metadata_sha256"]
                ),
                client=client,
            )
            self.assertEqual(document["status"], "blocked")
            self.assertFalse(destination.exists())
            self.assertEqual(client.download_calls, 0)
            validate_update_document(document)

    def test_stage_rejects_same_channel_digest_before_package_download(self):
        client = _StageClient(trust_digest="b" * 64)
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "stage"
            with self.assertRaisesRegex(UpdateError, "independent pin"):
                stage_latest_update(
                    "0.1.0a72",
                    destination,
                    approve_network=True,
                    approve_download=True,
                    approve_package_trust=True,
                    approve_package_revocation_network=True,
                    expected_trust_policy_sha256="a" * 64,
                    expected_release_metadata_sha256=(
                        client.release.to_document()["release_metadata_sha256"]
                    ),
                    client=client,
                )
            self.assertEqual(client.download_calls, 0)
            self.assertFalse(destination.exists())

    def test_existing_stage_destination_is_rejected_before_network(self):
        client = _StageClient()
        with tempfile.TemporaryDirectory() as directory, patch.object(
            client,
            "discover",
        ) as discover:
            destination = Path(directory) / "stage"
            destination.mkdir()
            with self.assertRaisesRegex(UpdateError, "must not already exist"):
                stage_latest_update(
                    "0.1.0a72",
                    destination,
                    approve_network=True,
                    approve_download=True,
                    approve_package_trust=True,
                    approve_package_revocation_network=True,
                    expected_trust_policy_sha256="a" * 64,
                    expected_release_metadata_sha256=(
                        client.release.to_document()["release_metadata_sha256"]
                    ),
                    client=client,
                )
            discover.assert_not_called()

    def test_stage_rejects_same_version_release_metadata_mutation(self):
        client = _StageClient()
        reviewed = client.release.to_document()["release_metadata_sha256"]
        client.release = replace(
            client.release,
            published_at="2026-08-05T00:00:01Z",
        )
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "stage"
            with self.assertRaisesRegex(UpdateError, "metadata changed"):
                stage_latest_update(
                    "0.1.0a72",
                    destination,
                    approve_network=True,
                    approve_download=True,
                    approve_package_trust=True,
                    approve_package_revocation_network=True,
                    expected_trust_policy_sha256="a" * 64,
                    expected_release_metadata_sha256=reviewed,
                    client=client,
                )
            self.assertEqual(client.download_calls, 0)
            self.assertFalse(destination.exists())

    def test_stage_passes_independent_pin_to_package_trust_and_never_installs(self):
        client = _StageClient()
        expected = "a" * 64

        def verified_stage(_archive, destination, **options):
            destination.mkdir()
            (destination / "PACKAGE_MANIFEST.json").write_text("{}")
            self.assertTrue(options["verify_signatures"])
            self.assertTrue(options["approve_trust_verification"])
            self.assertTrue(options["approve_revocation_network"])
            self.assertEqual(options["expected_policy_sha256"], expected)
            return {
                "healthy": True,
                "installable": True,
                "release_ready": True,
                "package": {"twilight_version": "0.1.0a73"},
                "trust": {
                    "status": "release-ready",
                    "policy": {
                        "profile": "authenticode-release",
                        "policy_digest": expected,
                    },
                },
            }

        with tempfile.TemporaryDirectory() as directory, patch(
            "twilight.updates.stage_package_archive",
            side_effect=verified_stage,
        ):
            destination = Path(directory) / "stage"
            document = stage_latest_update(
                "0.1.0a72",
                destination,
                approve_network=True,
                approve_download=True,
                approve_package_trust=True,
                approve_package_revocation_network=True,
                expected_trust_policy_sha256=expected,
                expected_release_metadata_sha256=(
                    client.release.to_document()["release_metadata_sha256"]
                ),
                client=client,
            )
            self.assertEqual(document["status"], "staged")
            self.assertEqual(document["trust_policy_digest"], expected)
            self.assertEqual(
                document["expected_trust_policy_digest"], expected
            )
            self.assertTrue(destination.is_dir())
            self.assertFalse(document["boundary"]["automatic_install_performed"])
            self.assertFalse(document["boundary"]["application_launched"])
            validate_update_document(document)
            compatibility = inspect_evidence_document(
                document,
                generated_at="fixed",
            )
            self.assertTrue(compatibility["compatibility"]["compatible"])

    def test_failed_stage_removes_partial_destination(self):
        client = _StageClient()

        def fail_after_extract(_archive, destination, **_options):
            destination.mkdir()
            (destination / "partial.exe").write_bytes(b"partial")
            raise UpdateError("fixture failure")

        with tempfile.TemporaryDirectory() as directory, patch(
            "twilight.updates.stage_package_archive",
            side_effect=fail_after_extract,
        ):
            destination = Path(directory) / "stage"
            with self.assertRaisesRegex(UpdateError, "fixture failure"):
                stage_latest_update(
                    "0.1.0a72",
                    destination,
                    approve_network=True,
                    approve_download=True,
                    approve_package_trust=True,
                    approve_package_revocation_network=True,
                    expected_trust_policy_sha256="a" * 64,
                    expected_release_metadata_sha256=(
                        client.release.to_document()["release_metadata_sha256"]
                    ),
                    client=client,
                )
            self.assertFalse(destination.exists())

    def test_writer_rejects_tampered_safety_boundary(self):
        document = check_for_updates("0.1.0a72")
        document["boundary"]["background_check_enabled"] = True
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "update.json"
            with self.assertRaisesRegex(UpdateError, "safety boundary"):
                write_update_json(document, destination)
            self.assertFalse(destination.exists())

    def test_writer_rejects_non_regular_destination(self):
        document = check_for_updates("0.1.0a72")
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "update.json"
            destination.mkdir()
            with self.assertRaisesRegex(UpdateError, "regular file"):
                write_update_json(document, destination)


if __name__ == "__main__":
    unittest.main()
