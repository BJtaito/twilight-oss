import hashlib
import io
import json
import shutil
import tempfile
import unittest
import urllib.request
import zipfile
from pathlib import Path
from unittest.mock import patch

from twilight.authenticode import WinTrustObservation, WinTrustSignatureObservation
from twilight.evidence_schema import inspect_evidence_document
from twilight.updates import (
    UPDATE_CHECK_DOCUMENT_TYPE,
    UPDATE_RELEASES_API,
    UPDATE_RELEASES_URL,
    UPDATE_STAGE_DOCUMENT_TYPE,
    GitHubUpdateClient,
    UpdateError,
    check_for_updates,
    stage_latest_update,
    write_update_json,
)

from test_package_lifecycle import _create_package, _write_policy_package


class _Response:
    def __init__(self, payload: bytes, url: str) -> None:
        self._stream = io.BytesIO(payload)
        self._url = url

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self._stream.close()

    def read(self, size: int = -1) -> bytes:
        return self._stream.read(size)

    def geturl(self) -> str:
        return self._url


class _Opener:
    def __init__(self, payloads: dict[str, bytes]) -> None:
        self.payloads = payloads
        self.calls: list[str] = []
        self.authorization: list[str | None] = []

    def open(self, request: urllib.request.Request, *, timeout: float):
        del timeout
        url = request.full_url
        self.calls.append(url)
        self.authorization.append(request.get_header("Authorization"))
        if url not in self.payloads:
            raise AssertionError(f"unexpected update request: {url}")
        return _Response(self.payloads[url], url)


def _asset(name: str, payload: bytes, *, version: str) -> dict:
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
            f"v{version}/{name}"
        ),
    }


def _release_metadata_pin(release: dict) -> str:
    opener = _Opener(
        {UPDATE_RELEASES_API: json.dumps([release]).encode()}
    )
    discovery = GitHubUpdateClient(
        opener=opener,
        token="fixture",
    ).discover("0.1.0a72")
    return str(
        discovery.release.to_document()["release_metadata_sha256"]
    )


def _release(version: str, package: bytes, digest: bytes) -> dict:
    package_name = f"Twilight-windows-x64-{version}.zip"
    digest_name = f"{package_name}.trust-policy.sha256"
    return {
        "id": 73,
        "tag_name": f"v{version}",
        "draft": False,
        "prerelease": "a" in version or "b" in version or "rc" in version,
        "published_at": "2026-07-30T00:00:00Z",
        "assets": [
            _asset(package_name, package, version=version),
            _asset(digest_name, digest, version=version),
        ],
    }


def _manual_release(version: str = "0.2.0b50") -> dict:
    package = b"fixture package"
    release = _release(version, package, b"unused")
    name = f"{release['assets'][0]['name']}.sha256"
    checksum = f"{hashlib.sha256(package).hexdigest()}  {release['assets'][0]['name']}\n"
    release["assets"][1] = _asset(name, checksum.encode(), version=version)
    return release


def _release_client(*releases: dict) -> GitHubUpdateClient:
    opener = _Opener({UPDATE_RELEASES_API: json.dumps(releases).encode()})
    return GitHubUpdateClient(opener=opener, token="fixture")


def _release_ready_archive(directory: Path, *, version: str) -> tuple[bytes, str]:
    root = _create_package(directory / "package", version=version)
    repository = Path(__file__).parents[1]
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
        (root / "assets" / "twilight-icon.json").read_text(encoding="utf-8")
    )
    metadata = (root / "assets" / "twilight-icon.json").read_bytes()
    manifest["application_identity"] = {
        "path": "assets/twilight-icon.json",
        "sha256": hashlib.sha256(metadata).hexdigest(),
        "master_sha256": identity["master"]["sha256"],
        "windows_sha256": identity["windows"]["sha256"],
    }
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    policy = _write_policy_package(root, release=True)

    archive = directory / "update.zip"
    prefix = f"Twilight-windows-x64-{version}"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as package_zip:
        for path in sorted(root.rglob("*")):
            if path.is_file():
                package_zip.write(
                    path,
                    f"{prefix}/{path.relative_to(root).as_posix()}",
                )
    return archive.read_bytes(), policy["policy_digest"]


def _trusted_signature(_path: Path) -> WinTrustObservation:
    return WinTrustObservation(
        True,
        0,
        "trusted test signature",
        signer_certificate_sha256="d" * 64,
        signer_certificate_bytes=1_024,
        signer_subject="CN=TWILIGHT Test Publisher",
        timestamp_present=True,
        timestamp_signer_count=1,
        timestamp_certificate_sha256="e" * 64,
        timestamp_certificate_bytes=2_048,
        timestamp_subject="CN=TWILIGHT Test TSA",
        secondary_signature_count=0,
        revocation_checked=True,
        network_requested=True,
        signatures=(
            WinTrustSignatureObservation(
                index=0,
                status_code=0,
                signer_certificate_sha256="d" * 64,
                signer_certificate_bytes=1_024,
                signer_subject="CN=TWILIGHT Test Publisher",
                timestamp_certificate_sha256="e" * 64,
                timestamp_certificate_bytes=2_048,
                timestamp_subject="CN=TWILIGHT Test TSA",
                timestamp_signer_count=1,
            ),
        ),
    )


class UpdateTests(unittest.TestCase):
    def test_check_requires_fresh_approval_without_network(self):
        class _ForbiddenClient:
            def discover(self, *_args, **_kwargs):
                raise AssertionError("network client must not be called")

        report = check_for_updates(
            "0.1.0a72",
            client=_ForbiddenClient(),
        )

        self.assertEqual(report["document_type"], UPDATE_CHECK_DOCUMENT_TYPE)
        self.assertEqual(report["schema_version"], "1.2")
        self.assertEqual(report["status"], "blocked")
        self.assertFalse(report["approval"]["network_approved_for_this_run"])
        self.assertFalse(report["boundary"]["network_requested"])
        self.assertFalse(report["boundary"]["background_check_enabled"])
        self.assertTrue(
            inspect_evidence_document(report)["compatibility"]["compatible"]
        )

    def test_discovery_selects_highest_compatible_exact_release(self):
        older_package = b"older"
        older_digest = b"0" * 64 + b"  PACKAGE_TRUST_POLICY.json\n"
        package = b"new package"
        digest = b"1" * 64 + b"  PACKAGE_TRUST_POLICY.json\n"
        releases = [
            _release("0.1.0a73", older_package, older_digest),
            _release("0.1.0a75", package, digest),
            {
                **_release("0.1.0a76", b"draft", digest),
                "draft": True,
            },
        ]
        metadata = json.dumps(releases).encode()
        opener = _Opener({UPDATE_RELEASES_API: metadata})
        client = GitHubUpdateClient(opener=opener, token="fixture")

        discovery = client.discover("0.1.0a72")

        self.assertEqual(discovery.latest_version, "0.1.0a75")
        self.assertEqual(discovery.release.version, "0.1.0a75")
        self.assertEqual(
            discovery.release.package.name,
            "Twilight-windows-x64-0.1.0a75.zip",
        )
        self.assertEqual(opener.calls, [UPDATE_RELEASES_API])

    def test_public_manual_download_saves_without_authentication(self):
        opener = _Opener({UPDATE_RELEASES_API: json.dumps([_manual_release()]).encode()})
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "check.json"
            with (
                patch.dict("os.environ", {}, clear=True),
                patch("twilight.updates.UPDATE_FEED_REQUIRES_TOKEN", False),
            ):
                client = GitHubUpdateClient(opener=opener)
                report = check_for_updates("0.2.0b49", approve_network=True, client=client)
                self.assertEqual(report["status"], "manual-download")
                self.assertFalse(report["feed"]["authenticated"])
                self.assertEqual(opener.calls, [UPDATE_RELEASES_API])
                self.assertEqual(opener.authorization, [None])
                self.assertEqual(
                    report["manual_download"]["release_url"],
                    f"{UPDATE_RELEASES_URL}/tag/v0.2.0b50",
                )
                self.assertTrue(write_update_json(report, output).samefile(output))
                self.assertEqual(json.loads(output.read_text(encoding="utf-8")), report)
                self.assertFalse(report["boundary"]["package_downloaded"])
            with (
                patch("twilight.updates.UPDATE_FEED_REQUIRES_TOKEN", True),
                self.assertRaisesRegex(UpdateError, "manual download evidence is invalid"),
            ):
                write_update_json(report, output)

    def test_check_lists_new_unsigned_prerelease_but_stage_never_downloads_it(self):
        release = _manual_release()
        release["html_url"] = "https://example.invalid/untrusted-link"
        client = _release_client(release, _manual_release("0.2.0b49"))
        report = check_for_updates("0.2.0b49", approve_network=True, client=client)

        self.assertEqual(report["status"], "manual-download")
        self.assertIsNone(report["release"])
        self.assertFalse(report["boundary"]["package_downloaded"])
        self.assertEqual(
            report["manual_download"],
            {
                "version": "0.2.0b50",
                "release_url": f"{UPDATE_RELEASES_URL}/tag/v0.2.0b50",
                "package_name": "Twilight-windows-x64-0.2.0b50.zip",
                "checksum_name": "Twilight-windows-x64-0.2.0b50.zip.sha256",
            },
        )
        self.assertTrue(inspect_evidence_document(report)["compatibility"]["compatible"])

        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "staged"
            with self.assertRaisesRegex(UpdateError, r"trust-policy\.sha256; found 0"):
                stage_latest_update(
                    "0.2.0b49",
                    destination,
                    approve_network=True,
                    approve_download=True,
                    approve_package_trust=True,
                    approve_package_revocation_network=True,
                    expected_trust_policy_sha256="a" * 64,
                    expected_release_metadata_sha256="b" * 64,
                    client=client,
                )
            self.assertEqual(list(Path(directory).iterdir()), [])
        self.assertEqual(client.opener.calls, [UPDATE_RELEASES_API, UPDATE_RELEASES_API])

        report["manual_download"]["release_url"] = release["html_url"]
        self.assertFalse(inspect_evidence_document(report)["compatibility"]["compatible"])

    def test_check_does_not_treat_invalid_release_metadata_as_manual(self):
        no_checksum = _manual_release()
        no_checksum["assets"].pop()
        invalid_zip = _manual_release()
        invalid_zip["assets"][0]["browser_download_url"] = "https://github.com:bad/zip"
        invalid_trust = _release("0.2.0b50", b"package", b"digest")
        invalid_trust["assets"][1]["state"] = "new"
        invalid_trust["assets"].append(_manual_release()["assets"][1])
        duplicate_trust = _release("0.2.0b50", b"package", b"digest")
        duplicate_trust["assets"].extend(
            (duplicate_trust["assets"][1].copy(), _manual_release()["assets"][1])
        )

        for release, error in (
            (no_checksum, r"\.zip\.sha256; found 0"),
            (invalid_zip, "invalid update URL"),
            (invalid_trust, "not fully uploaded"),
            (duplicate_trust, r"trust-policy\.sha256; found 2"),
            (_manual_release("0.2.0"), r"trust-policy\.sha256; found 0"),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(UpdateError, error):
                check_for_updates(
                    "0.2.0b49", approve_network=True, client=_release_client(release)
                )

    def test_unsigned_prerelease_is_ignored_on_stable_channel_or_at_same_version(self):
        for version, channel, status in (
            ("0.2.0b49", False, "no-compatible-release"),
            ("0.2.0b50", None, "up-to-date"),
        ):
            with self.subTest(version=version, channel=channel):
                report = check_for_updates(
                    version,
                    approve_network=True,
                    include_prerelease=channel,
                    client=_release_client(_manual_release()),
                )
                self.assertEqual(report["status"], status)
                self.assertIsNone(report["manual_download"])

    def test_signed_check_1_1_still_requires_its_release_metadata_pin(self):
        report = check_for_updates(
            "0.2.0b49",
            approve_network=True,
            client=_release_client(_release("0.2.0b50", b"package", b"digest")),
        )
        self.assertEqual(report["status"], "update-available")
        self.assertIsNone(report.pop("manual_download"))
        report["schema_version"] = "1.1"
        inspected = inspect_evidence_document(report)["compatibility"]
        self.assertTrue(inspected["compatible"])
        self.assertEqual(inspected["status"], "backward_compatible")

        report["release"].pop("release_metadata_sha256")
        self.assertFalse(inspect_evidence_document(report)["compatibility"]["compatible"])

    def test_stable_channel_ignores_prerelease(self):
        stable_package = b"stable"
        digest = b"1" * 64 + b"  PACKAGE_TRUST_POLICY.json\n"
        releases = [
            _release("1.0.1a1", b"prerelease", digest),
            _release("1.0.0", stable_package, digest),
        ]
        opener = _Opener(
            {UPDATE_RELEASES_API: json.dumps(releases).encode()}
        )

        discovery = GitHubUpdateClient(
            opener=opener, token="fixture"
        ).discover("0.9.0")

        self.assertEqual(discovery.release.version, "1.0.0")

        opener = _Opener(
            {UPDATE_RELEASES_API: json.dumps(releases).encode()}
        )
        report = check_for_updates(
            "0.9.0",
            approve_network=True,
            include_prerelease=False,
            client=GitHubUpdateClient(opener=opener, token="fixture"),
        )
        self.assertEqual(report["channel"], "stable")

    def test_metadata_rejects_duplicate_asset_and_wrong_url(self):
        package = b"package"
        digest = b"1" * 64 + b"  PACKAGE_TRUST_POLICY.json\n"
        release = _release("0.1.0a73", package, digest)
        release["assets"].append(dict(release["assets"][0]))
        opener = _Opener(
            {UPDATE_RELEASES_API: json.dumps([release]).encode()}
        )
        with self.assertRaisesRegex(UpdateError, "exactly one"):
            GitHubUpdateClient(
                opener=opener, token="fixture"
            ).discover("0.1.0a72")

        release = _release("0.1.0a73", package, digest)
        release["assets"][0]["browser_download_url"] = (
            "https://github.com/another/project/releases/download/"
            "v0.1.0a73/Twilight-windows-x64-0.1.0a73.zip"
        )
        opener = _Opener(
            {UPDATE_RELEASES_API: json.dumps([release]).encode()}
        )
        with self.assertRaisesRegex(UpdateError, "exact TWILIGHT release path"):
            GitHubUpdateClient(
                opener=opener, token="fixture"
            ).discover("0.1.0a72")

        release = _release("0.1.0a73", package, digest)
        release["assets"][0]["state"] = "starter"
        opener = _Opener(
            {UPDATE_RELEASES_API: json.dumps([release]).encode()}
        )
        with self.assertRaisesRegex(UpdateError, "not fully uploaded"):
            GitHubUpdateClient(
                opener=opener, token="fixture"
            ).discover("0.1.0a72")

    def test_stage_requires_all_fresh_approvals_without_network(self):
        class _ForbiddenClient:
            def discover(self, *_args, **_kwargs):
                raise AssertionError("network client must not be called")

        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "staged"
            report = stage_latest_update(
                "0.1.0a72",
                destination,
                approve_network=True,
                approve_download=True,
                approve_package_trust=False,
                client=_ForbiddenClient(),
            )

            self.assertFalse(destination.exists())
        self.assertEqual(report["document_type"], UPDATE_STAGE_DOCUMENT_TYPE)
        self.assertEqual(report["status"], "blocked")
        self.assertFalse(report["boundary"]["network_requested"])
        self.assertFalse(report["approval"]["stored_for_replay"])
        self.assertFalse(
            report["approval"][
                "package_revocation_network_approved_for_this_run"
            ]
        )

    def test_downloads_and_stages_release_ready_package_without_installing(self):
        with tempfile.TemporaryDirectory() as directory:
            temporary = Path(directory)
            package, policy_digest = _release_ready_archive(
                temporary,
                version="0.1.0a73",
            )
            digest = (
                f"{policy_digest}  PACKAGE_TRUST_POLICY.json\n".encode()
            )
            release = _release("0.1.0a73", package, digest)
            package_url = release["assets"][0]["url"]
            digest_url = release["assets"][1]["url"]
            opener = _Opener(
                {
                    UPDATE_RELEASES_API: json.dumps([release]).encode(),
                    package_url: package,
                    digest_url: digest,
                }
            )
            destination = temporary / "staged"

            report = stage_latest_update(
                "0.1.0a72",
                destination,
                approve_network=True,
                approve_download=True,
                approve_package_trust=True,
                approve_package_revocation_network=True,
                expected_trust_policy_sha256=policy_digest,
                expected_release_metadata_sha256=(
                    _release_metadata_pin(release)
                ),
                client=GitHubUpdateClient(opener=opener, token="fixture"),
                authenticode_adapter=_trusted_signature,
            )

            self.assertTrue(destination.is_dir())
            self.assertTrue((destination / "Twilight" / "Twilight.exe").is_file())
            self.assertEqual(
                list(temporary.glob(".twilight-update-*")),
                [],
            )
        self.assertEqual(report["status"], "staged")
        self.assertTrue(report["download"]["github_digest_match"])
        self.assertEqual(report["trust_policy_digest"], policy_digest)
        self.assertEqual(report["schema_version"], "1.2")
        self.assertTrue(report["package"]["release_ready"])
        self.assertEqual(
            report["release_metadata_sha256"],
            report["expected_release_metadata_sha256"],
        )
        self.assertTrue(
            report["approval"][
                "package_revocation_network_approved_for_this_run"
            ]
        )
        self.assertFalse(report["boundary"]["automatic_install_performed"])
        self.assertFalse(report["boundary"]["application_launched"])
        self.assertTrue(
            inspect_evidence_document(report)["compatibility"]["compatible"]
        )

        stored_a73 = json.loads(json.dumps(report))
        stored_a73["schema_version"] = "1.0"
        stored_a73["release"].pop("release_metadata_sha256")
        stored_a73.pop("release_metadata_sha256")
        stored_a73.pop("expected_release_metadata_sha256")
        stored_a73["approval"].pop(
            "package_revocation_network_approved_for_this_run"
        )
        backward = inspect_evidence_document(stored_a73)
        self.assertTrue(backward["compatibility"]["compatible"])
        self.assertEqual(
            backward["compatibility"]["status"],
            "backward_compatible",
        )

        unlinked = json.loads(json.dumps(report))
        unlinked["package"]["package"]["twilight_version"] = "0.1.0a74"
        invalid = inspect_evidence_document(unlinked)
        self.assertFalse(invalid["compatibility"]["compatible"])
        self.assertIn(
            "update_document_invalid",
            {item["code"] for item in invalid["checks"]},
        )

        report["boundary"]["automatic_install_performed"] = True
        invalid = inspect_evidence_document(report)
        self.assertFalse(invalid["compatibility"]["compatible"])
        self.assertIn(
            "update_document_invalid",
            {item["code"] for item in invalid["checks"]},
        )

    def test_digest_mismatch_removes_partial_download_and_destination(self):
        package = b"not a zip"
        digest = b"1" * 64 + b"  PACKAGE_TRUST_POLICY.json\n"
        release = _release("0.1.0a73", package, digest)
        release["assets"][0]["digest"] = f"sha256:{'0' * 64}"
        package_url = release["assets"][0]["url"]
        digest_url = release["assets"][1]["url"]
        opener = _Opener(
            {
                UPDATE_RELEASES_API: json.dumps([release]).encode(),
                package_url: package,
                digest_url: digest,
            }
        )
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "staged"
            with self.assertRaisesRegex(UpdateError, "does not match"):
                stage_latest_update(
                    "0.1.0a72",
                    destination,
                    approve_network=True,
                    approve_download=True,
                    approve_package_trust=True,
                    approve_package_revocation_network=True,
                    expected_trust_policy_sha256="1" * 64,
                    expected_release_metadata_sha256=(
                        _release_metadata_pin(release)
                    ),
                    client=GitHubUpdateClient(opener=opener, token="fixture"),
                    authenticode_adapter=_trusted_signature,
                )
            self.assertFalse(destination.exists())
            self.assertEqual(
                list(Path(directory).glob(".twilight-update-*")),
                [],
            )

    def test_download_failure_does_not_delete_a_raced_destination(self):
        package = b"package"
        policy_digest = "1" * 64
        digest = (
            f"{policy_digest}  PACKAGE_TRUST_POLICY.json\n".encode()
        )
        release = _release("0.1.0a73", package, digest)
        digest_url = release["assets"][1]["url"]
        opener = _Opener(
            {
                UPDATE_RELEASES_API: json.dumps([release]).encode(),
                digest_url: digest,
            }
        )
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "raced"

            class _RacingClient(GitHubUpdateClient):
                def download_package(self, _asset, _archive):
                    destination.mkdir()
                    (destination / "owner.txt").write_text("other process")
                    raise UpdateError("simulated download failure")

            with self.assertRaisesRegex(UpdateError, "simulated"):
                stage_latest_update(
                    "0.1.0a72",
                    destination,
                    approve_network=True,
                    approve_download=True,
                    approve_package_trust=True,
                    approve_package_revocation_network=True,
                    expected_trust_policy_sha256=policy_digest,
                    expected_release_metadata_sha256=(
                        _release_metadata_pin(release)
                    ),
                    client=_RacingClient(opener=opener, token="fixture"),
                    authenticode_adapter=_trusted_signature,
                )

            self.assertEqual(
                (destination / "owner.txt").read_text(),
                "other process",
            )

    def test_report_overwrite_is_limited_to_same_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "update.json"
            check = check_for_updates("0.1.0a72")
            write_update_json(check, path)
            write_update_json(check, path)
            stage = stage_latest_update("0.1.0a72", Path(directory) / "staged")
            with self.assertRaisesRegex(UpdateError, "different document"):
                write_update_json(stage, path)
            self.assertEqual(
                json.loads(path.read_text())["document_type"],
                UPDATE_CHECK_DOCUMENT_TYPE,
            )


if __name__ == "__main__":
    unittest.main()
