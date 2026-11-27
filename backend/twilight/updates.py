from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from twilight.authenticode import TrustAdapter
from twilight.package_lifecycle import (
    MAX_ARCHIVE_BYTES,
    compare_versions,
    stage_package_archive,
)


UPDATE_CHECK_DOCUMENT_TYPE = "twilight-update-check"
UPDATE_STAGE_DOCUMENT_TYPE = "twilight-update-stage"
UPDATE_CHECK_SCHEMA_VERSION = "1.2"
SUPPORTED_UPDATE_CHECK_SCHEMAS = frozenset({"1.0", "1.1", "1.2"})
UPDATE_STAGE_SCHEMA_VERSION = "1.2"
SUPPORTED_UPDATE_STAGE_SCHEMAS = frozenset({"1.0", "1.1", "1.2"})
UPDATE_REPOSITORY = "BJtaito/twilight-oss"
# The private repository needs a token. The public export (tools/export_public.py)
# points UPDATE_REPOSITORY at the public repository and sets this to False, so
# anonymous checks work there and a supplied token is still validated and used.
UPDATE_FEED_REQUIRES_TOKEN = False
UPDATE_RELEASES_URL = f"https://github.com/{UPDATE_REPOSITORY}/releases"
UPDATE_RELEASES_API = (
    "https://api.github.com/repos/BJtaito/twilight-oss/releases?per_page=20"
)
MAX_RELEASE_METADATA_BYTES = 1024 * 1024
MAX_RELEASE_COUNT = 20
MAX_RELEASE_ASSETS = 100
MAX_TRUST_DIGEST_BYTES = 4 * 1024
MAX_MANUAL_CHECKSUM_BYTES = 4 * 1024
_VERSION_RE = re.compile(
    r"^(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)\."
    r"(?P<patch>0|[1-9]\d*)(?:(?P<stage>a|b|rc)(?P<number>0|[1-9]\d*))?$"
)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ALLOWED_HOSTS = frozenset(
    {
        "api.github.com",
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    }
)


class UpdateError(OSError):
    """Raised when update metadata or downloaded bytes fail closed."""


@dataclass(frozen=True, slots=True)
class UpdateAsset:
    name: str
    url: str
    browser_url: str
    size: int
    sha256: str

    def to_document(self) -> dict[str, object]:
        return {
            "name": self.name,
            "url": self.url,
            "browser_url": self.browser_url,
            "bytes": self.size,
            "sha256": self.sha256,
        }


@dataclass(frozen=True, slots=True)
class UpdateRelease:
    release_id: int
    tag: str
    version: str
    prerelease: bool
    published_at: str | None
    package: UpdateAsset
    trust_digest: UpdateAsset

    def to_document(self) -> dict[str, object]:
        document = {
            "repository": UPDATE_REPOSITORY,
            "release_id": self.release_id,
            "tag": self.tag,
            "version": self.version,
            "prerelease": self.prerelease,
            "published_at": self.published_at,
            "package": self.package.to_document(),
            "trust_digest": self.trust_digest.to_document(),
        }
        document["release_metadata_sha256"] = _release_metadata_digest(document)
        return document


@dataclass(frozen=True, slots=True)
class ManualUpdate:
    """A prerelease listing for a browser handoff, with no staging authority."""

    version: str

    def to_document(self) -> dict[str, str]:
        tag = urllib.parse.quote(f"v{self.version}", safe="")
        package_name = f"Twilight-windows-x64-{self.version}.zip"
        return {
            "version": self.version,
            "release_url": f"{UPDATE_RELEASES_URL}/tag/{tag}",
            "package_name": package_name,
            "checksum_name": f"{package_name}.sha256",
        }


@dataclass(frozen=True, slots=True)
class UpdateDiscovery:
    release: UpdateRelease | None
    latest_version: str | None
    release_count: int
    authenticated: bool
    channel: str = "prerelease"
    manual_download: ManualUpdate | None = None


def _private_feed_error(reason: str) -> UpdateError:
    return UpdateError(
        f"{reason}. Set TWILIGHT_GITHUB_TOKEN in the current process with "
        f"read access to {UPDATE_REPOSITORY}, or sign in to GitHub in your browser "
        f"and open {UPDATE_RELEASES_URL}."
    )


class _UpdateRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _validate_update_url(newurl)
        redirected = super().redirect_request(
            req,
            fp,
            code,
            msg,
            headers,
            newurl,
        )
        if redirected is not None and (
            urllib.parse.urlsplit(req.full_url).hostname
            != urllib.parse.urlsplit(newurl).hostname
        ):
            redirected.remove_header("Authorization")
        return redirected


class GitHubUpdateClient:
    def __init__(
        self,
        *,
        opener: Any | None = None,
        token: str | None = None,
        timeout_seconds: float = 30.0,
        max_metadata_bytes: int = MAX_RELEASE_METADATA_BYTES,
        max_package_bytes: int = MAX_ARCHIVE_BYTES,
    ) -> None:
        if not 1 <= max_metadata_bytes <= MAX_RELEASE_METADATA_BYTES:
            raise ValueError("update metadata boundary is invalid")
        if not 1 <= max_package_bytes <= MAX_ARCHIVE_BYTES:
            raise ValueError("update package boundary is invalid")
        if not 1 <= timeout_seconds <= 120:
            raise ValueError("update timeout boundary is invalid")
        if token is None:
            token = os.environ.get("TWILIGHT_GITHUB_TOKEN")
        if token is None and UPDATE_FEED_REQUIRES_TOKEN:
            raise _private_feed_error(
                "The private TWILIGHT update feed requires authentication"
            )
        if token is not None and (
            not 1 <= len(token) <= 4096
            or not token.isascii()
            or any(character.isspace() for character in token)
            or any(ord(character) < 0x21 or ord(character) > 0x7E for character in token)
        ):
            raise _private_feed_error("TWILIGHT_GITHUB_TOKEN has an invalid format")
        self.opener = opener or urllib.request.build_opener(
            _UpdateRedirectHandler()
        )
        self.timeout_seconds = timeout_seconds
        self.max_metadata_bytes = max_metadata_bytes
        self.max_package_bytes = max_package_bytes
        self._token = token

    def discover(
        self,
        current_version: str,
        *,
        include_prerelease: bool | None = None,
        allow_manual: bool = False,
    ) -> UpdateDiscovery:
        _validate_version(current_version)
        if include_prerelease is not None and not isinstance(
            include_prerelease, bool
        ):
            raise ValueError("include_prerelease must be bool or None")
        if include_prerelease is None:
            include_prerelease = _is_prerelease(current_version)
        channel = "prerelease" if include_prerelease else "stable"
        releases = self._json(UPDATE_RELEASES_API)
        if not isinstance(releases, list):
            raise UpdateError("GitHub update metadata root must be an array")
        if len(releases) > MAX_RELEASE_COUNT:
            raise UpdateError("GitHub update metadata exceeds the release limit")

        eligible: list[tuple[str, Mapping[str, object]]] = []
        seen_versions: set[str] = set()
        for raw in releases:
            if not isinstance(raw, Mapping):
                raise UpdateError("GitHub update release entry must be an object")
            draft = raw.get("draft")
            if draft is True:
                continue
            if draft is not False:
                raise UpdateError("GitHub update release draft state is invalid")
            tag = raw.get("tag_name")
            prerelease = raw.get("prerelease")
            if not isinstance(tag, str) or not tag.startswith("v"):
                continue
            version = tag[1:]
            if _VERSION_RE.fullmatch(version) is None:
                continue
            expected_prerelease = _is_prerelease(version)
            if not isinstance(prerelease, bool) or prerelease != expected_prerelease:
                raise UpdateError(
                    f"release {tag} prerelease state does not match its version"
                )
            if prerelease and not include_prerelease:
                continue
            if version in seen_versions:
                raise UpdateError(f"duplicate update release version: {version}")
            seen_versions.add(version)
            eligible.append((version, raw))

        latest: tuple[str, Mapping[str, object]] | None = None
        for candidate in eligible:
            if latest is None or compare_versions(
                candidate[0],
                latest[0],
            ) > 0:
                latest = candidate
        if latest is None:
            return UpdateDiscovery(
                None,
                None,
                len(eligible),
                self._token is not None,
                channel,
            )
        latest_version, document = latest
        if compare_versions(latest_version, current_version) <= 0:
            return UpdateDiscovery(
                None,
                latest_version,
                len(eligible),
                self._token is not None,
                channel,
            )
        candidate = self._release(
            document, version=latest_version, allow_manual=allow_manual
        )
        return UpdateDiscovery(
            candidate if isinstance(candidate, UpdateRelease) else None,
            latest_version,
            len(eligible),
            self._token is not None,
            channel,
            manual_download=candidate if isinstance(candidate, ManualUpdate) else None,
        )

    def read_trust_policy_digest(self, asset: UpdateAsset) -> str:
        payload = self._download_bytes(
            asset,
            maximum=MAX_TRUST_DIGEST_BYTES,
        )
        try:
            text = payload.decode("ascii")
        except UnicodeError as exc:
            raise UpdateError("update Trust Policy digest is not ASCII") from exc
        lines = text.splitlines()
        if len(lines) != 1:
            raise UpdateError("update Trust Policy digest must contain one line")
        match = re.fullmatch(
            r"([0-9a-f]{64})  PACKAGE_TRUST_POLICY\.json",
            lines[0],
        )
        if match is None:
            raise UpdateError(
                "update Trust Policy digest has an invalid canonical format"
            )
        return match.group(1)

    def download_package(
        self,
        asset: UpdateAsset,
        destination: Path,
    ) -> tuple[str, int]:
        if asset.size > self.max_package_bytes:
            raise UpdateError("update package exceeds the download boundary")
        return self._download_to_file(
            asset,
            destination,
            maximum=self.max_package_bytes,
        )

    def _release(
        self,
        document: Mapping[str, object],
        *,
        version: str,
        allow_manual: bool,
    ) -> UpdateRelease | ManualUpdate:
        tag = f"v{version}"
        if document.get("tag_name") != tag:
            raise UpdateError("selected update tag changed during validation")
        release_id = document.get("id")
        if (
            isinstance(release_id, bool)
            or not isinstance(release_id, int)
            or release_id < 1
        ):
            raise UpdateError("update release id is invalid")
        published_at = document.get("published_at")
        if not isinstance(published_at, str) or not 1 <= len(published_at) <= 128:
            raise UpdateError("update release timestamp is invalid")
        try:
            parsed_published_at = datetime.fromisoformat(
                published_at.replace("Z", "+00:00")
            )
        except ValueError as exc:
            raise UpdateError("update release timestamp is invalid") from exc
        if parsed_published_at.tzinfo is None:
            raise UpdateError("update release timestamp has no timezone")
        raw_assets = document.get("assets")
        if not isinstance(raw_assets, list):
            raise UpdateError("update release has no asset list")
        if len(raw_assets) > MAX_RELEASE_ASSETS:
            raise UpdateError("update release exceeds the asset limit")
        package_name = f"Twilight-windows-x64-{version}.zip"
        digest_name = f"{package_name}.trust-policy.sha256"
        package = self._asset(
            raw_assets,
            tag=tag,
            name=package_name,
            maximum=self.max_package_bytes,
        )
        if (
            allow_manual
            and _is_prerelease(version)
            and not any(
                isinstance(asset, Mapping) and asset.get("name") == digest_name
                for asset in raw_assets
            )
        ):
            if any(
                not isinstance(asset, Mapping)
                or not isinstance(asset.get("name"), str)
                for asset in raw_assets
            ):
                raise UpdateError("update release asset inventory is invalid")
            self._asset(
                raw_assets,
                tag=tag,
                name=f"{package_name}.sha256",
                maximum=MAX_MANUAL_CHECKSUM_BYTES,
            )
            return ManualUpdate(version)
        return UpdateRelease(
            release_id=release_id,
            tag=tag,
            version=version,
            prerelease=bool(document.get("prerelease")),
            published_at=published_at,
            package=package,
            trust_digest=self._asset(
                raw_assets,
                tag=tag,
                name=digest_name,
                maximum=MAX_TRUST_DIGEST_BYTES,
            ),
        )

    def _asset(
        self,
        assets: list[object],
        *,
        tag: str,
        name: str,
        maximum: int,
    ) -> UpdateAsset:
        matches = [
            raw
            for raw in assets
            if isinstance(raw, Mapping) and raw.get("name") == name
        ]
        if len(matches) != 1:
            raise UpdateError(
                f"expected exactly one update asset named {name}; "
                f"found {len(matches)}"
            )
        raw = matches[0]
        if raw.get("state") != "uploaded":
            raise UpdateError(f"update asset {name} is not fully uploaded")
        size = raw.get("size")
        if (
            isinstance(size, bool)
            or not isinstance(size, int)
            or not 1 <= size <= maximum
        ):
            raise UpdateError(f"update asset {name} has an invalid byte count")
        digest = raw.get("digest")
        if not isinstance(digest, str) or not digest.startswith("sha256:"):
            raise UpdateError(f"update asset {name} has no GitHub SHA-256")
        sha256 = digest.removeprefix("sha256:")
        if _SHA256_RE.fullmatch(sha256) is None:
            raise UpdateError(f"update asset {name} GitHub SHA-256 is invalid")
        asset_id = raw.get("id")
        url = raw.get("url")
        browser_url = raw.get("browser_download_url")
        if (
            isinstance(asset_id, bool)
            or not isinstance(asset_id, int)
            or asset_id < 1
            or not isinstance(url, str)
            or not isinstance(browser_url, str)
        ):
            raise UpdateError(f"update asset {name} has no download URL")
        _validate_update_url(url)
        _validate_update_url(browser_url)
        expected_api_path = (
            f"/repos/{UPDATE_REPOSITORY}/releases/assets/{asset_id}"
        )
        expected_path = (
            f"/{UPDATE_REPOSITORY}/releases/download/"
            f"{urllib.parse.quote(tag, safe='')}/"
            f"{urllib.parse.quote(name, safe='')}"
        )
        parsed_api = urllib.parse.urlsplit(url)
        parsed = urllib.parse.urlsplit(browser_url)
        if (
            parsed_api.hostname != "api.github.com"
            or parsed_api.path != expected_api_path
            or parsed_api.query
            or
            parsed.hostname != "github.com"
            or parsed.path != expected_path
            or parsed.query
        ):
            raise UpdateError(
                f"update asset {name} URL is not the exact TWILIGHT release path"
            )
        return UpdateAsset(name, url, browser_url, size, sha256)

    def _download_bytes(
        self,
        asset: UpdateAsset,
        *,
        maximum: int,
    ) -> bytes:
        request = _request(
            asset.url,
            accept="application/octet-stream",
            token=self._token,
        )
        try:
            with self.opener.open(
                request,
                timeout=self.timeout_seconds,
            ) as response:
                _validate_update_url(response.geturl())
                payload = response.read(maximum + 1)
        except (OSError, urllib.error.URLError) as exc:
            raise UpdateError(
                "could not download update asset "
                f"{asset.name} ({type(exc).__name__})"
            ) from exc
        if len(payload) > maximum or len(payload) != asset.size:
            raise UpdateError(
                f"downloaded update asset {asset.name} size does not match metadata"
            )
        if hashlib.sha256(payload).hexdigest() != asset.sha256:
            raise UpdateError(
                f"downloaded update asset {asset.name} SHA-256 does not match GitHub metadata"
            )
        return payload

    def _download_to_file(
        self,
        asset: UpdateAsset,
        destination: Path,
        *,
        maximum: int,
    ) -> tuple[str, int]:
        _validate_update_url(asset.url)
        digest = hashlib.sha256()
        written = 0
        request = _request(
            asset.url,
            accept="application/octet-stream",
            token=self._token,
        )
        try:
            with self.opener.open(
                request,
                timeout=self.timeout_seconds,
            ) as response:
                _validate_update_url(response.geturl())
                with destination.open("xb") as stream:
                    while chunk := response.read(1024 * 1024):
                        written += len(chunk)
                        if written > maximum:
                            raise UpdateError(
                                "downloaded update package exceeded its byte boundary"
                            )
                        digest.update(chunk)
                        stream.write(chunk)
        except UpdateError:
            if destination.exists():
                destination.unlink()
            raise
        except (OSError, urllib.error.URLError) as exc:
            if destination.exists():
                destination.unlink()
            raise UpdateError(
                "could not download update asset "
                f"{asset.name} ({type(exc).__name__})"
            ) from exc
        actual_sha256 = digest.hexdigest()
        if written != asset.size or actual_sha256 != asset.sha256:
            if destination.exists():
                destination.unlink()
            raise UpdateError(
                f"downloaded update asset {asset.name} does not match GitHub metadata"
            )
        return actual_sha256, written

    def _json(self, url: str) -> object:
        _validate_update_url(url)
        request = _request(
            url,
            accept="application/vnd.github+json",
            token=self._token,
        )
        try:
            with self.opener.open(
                request,
                timeout=self.timeout_seconds,
            ) as response:
                _validate_update_url(response.geturl())
                payload = response.read(self.max_metadata_bytes + 1)
        except (OSError, urllib.error.URLError) as exc:
            if isinstance(exc, urllib.error.HTTPError):
                if not UPDATE_FEED_REQUIRES_TOKEN:
                    raise UpdateError(
                        "GitHub did not provide the public TWILIGHT update feed "
                        f"(HTTP {exc.code}). Try again later or open "
                        f"{UPDATE_RELEASES_URL} in your browser."
                    ) from None
                if exc.code in {401, 403, 404}:
                    raise _private_feed_error(
                        "GitHub did not provide the private TWILIGHT update feed "
                        f"(HTTP {exc.code})"
                    ) from None
            raise UpdateError(
                "could not read TWILIGHT update metadata "
                f"({type(exc).__name__})"
            ) from exc
        if len(payload) > self.max_metadata_bytes:
            raise UpdateError("TWILIGHT update metadata exceeded the size limit")
        try:
            return json.loads(payload.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise UpdateError(
                f"invalid TWILIGHT update metadata ({type(exc).__name__})"
            ) from exc


def check_for_updates(
    current_version: str,
    *,
    approve_network: bool = False,
    include_prerelease: bool | None = None,
    client: GitHubUpdateClient | None = None,
) -> dict[str, object]:
    _validate_version(current_version)
    checked_at = _utc_now()
    channel = (
        "prerelease"
        if include_prerelease is True
        or (include_prerelease is None and _is_prerelease(current_version))
        else "stable"
    )
    if not approve_network:
        return _check_document(
            current_version=current_version,
            checked_at=checked_at,
            status="blocked",
            message="Update metadata lookup requires fresh network approval.",
            discovery=None,
            network_approved=False,
            channel=channel,
        )
    discovery = (client or GitHubUpdateClient()).discover(
        current_version,
        include_prerelease=include_prerelease,
        allow_manual=True,
    )
    if discovery.release is not None:
        status = "update-available"
        message = (
            f"TWILIGHT {discovery.release.version} is available for explicit "
            "download and verified staging."
        )
    elif discovery.manual_download is not None:
        status = "manual-download"
        message = (
            f"TWILIGHT {discovery.manual_download.version} is available from GitHub. "
            "This prerelease has no Trust Policy digest for verified staging."
        )
    elif discovery.latest_version is None:
        status = "no-compatible-release"
        message = "No compatible TWILIGHT release was found in the bounded feed."
    else:
        status = "up-to-date"
        message = (
            f"No newer compatible release was found; latest is "
            f"{discovery.latest_version}."
        )
    return _check_document(
        current_version=current_version,
        checked_at=checked_at,
        status=status,
        message=message,
        discovery=discovery,
        network_approved=True,
        channel=discovery.channel,
    )


def stage_latest_update(
    current_version: str,
    destination: str | Path,
    *,
    approve_network: bool = False,
    approve_download: bool = False,
    approve_package_trust: bool = False,
    approve_package_revocation_network: bool = False,
    expected_trust_policy_sha256: str | None = None,
    expected_release_metadata_sha256: str | None = None,
    include_prerelease: bool | None = None,
    client: GitHubUpdateClient | None = None,
    authenticode_adapter: TrustAdapter | None = None,
) -> dict[str, object]:
    _validate_version(current_version)
    started_at = _utc_now()
    channel = (
        "prerelease"
        if include_prerelease is True
        or (include_prerelease is None and _is_prerelease(current_version))
        else "stable"
    )
    approvals = {
        "network_approved_for_this_run": bool(approve_network),
        "download_approved_for_this_run": bool(approve_download),
        "package_trust_approved_for_this_run": bool(
            approve_package_trust
        ),
        "package_revocation_network_approved_for_this_run": bool(
            approve_package_revocation_network
        ),
        "stored_for_replay": False,
    }
    if not all(
        (
            approve_network,
            approve_download,
            approve_package_trust,
            approve_package_revocation_network,
        )
    ):
        return _stage_document(
            current_version=current_version,
            started_at=started_at,
            status="blocked",
            message=(
                "Update staging requires fresh metadata-network, download, Package "
                "Trust, and Package Revocation Network approvals."
            ),
            approvals=approvals,
            release=None,
            download=None,
            trust_policy_digest=None,
            destination=None,
            package=None,
            authenticated=False,
            channel=channel,
        )
    if (
        not isinstance(expected_trust_policy_sha256, str)
        or _SHA256_RE.fullmatch(expected_trust_policy_sha256) is None
    ):
        raise UpdateError(
            "update staging requires an independently obtained lowercase "
            "Trust Policy SHA-256"
        )
    if (
        not isinstance(expected_release_metadata_sha256, str)
        or _SHA256_RE.fullmatch(expected_release_metadata_sha256) is None
    ):
        raise UpdateError(
            "update staging requires the lowercase Release Metadata SHA-256 "
            "pinned from a reviewed update check"
        )

    destination_path = Path(destination).expanduser().absolute()
    if destination_path.exists() or destination_path.is_symlink():
        raise UpdateError("update staging destination must not already exist")

    update_client = client or GitHubUpdateClient()
    discovery = update_client.discover(
        current_version,
        include_prerelease=include_prerelease,
    )
    if discovery.release is None:
        return _stage_document(
            current_version=current_version,
            started_at=started_at,
            status="up-to-date",
            message="No newer compatible release is available to stage.",
            approvals=approvals,
            release=None,
            download=None,
            trust_policy_digest=None,
            destination=None,
            package=None,
            authenticated=discovery.authenticated,
            channel=discovery.channel,
        )

    release = discovery.release
    release_document = release.to_document()
    release_metadata_sha256 = str(
        release_document["release_metadata_sha256"]
    )
    if release_metadata_sha256 != expected_release_metadata_sha256:
        raise UpdateError(
            "release metadata changed after the reviewed continuity pin"
        )
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_root = Path(
        tempfile.mkdtemp(
            prefix=f".twilight-update-{uuid.uuid4().hex[:8]}-",
            dir=destination_path.parent,
        )
    )
    archive_path = temporary_root / release.package.name
    verified_stage = temporary_root / "verified-stage"
    destination_owned = False
    try:
        trust_policy_digest = update_client.read_trust_policy_digest(
            release.trust_digest
        )
        if trust_policy_digest != expected_trust_policy_sha256:
            raise UpdateError(
                "release Trust Policy digest does not match the independent pin"
            )
        archive_sha256, archive_bytes = update_client.download_package(
            release.package,
            archive_path,
        )
        package = stage_package_archive(
            archive_path,
            verified_stage,
            verify_signatures=True,
            approve_trust_verification=True,
            approve_revocation_network=True,
            expected_policy_sha256=expected_trust_policy_sha256,
            authenticode_adapter=authenticode_adapter,
        )
        trust = package.get("trust")
        trust = trust if isinstance(trust, Mapping) else {}
        policy = trust.get("policy")
        policy = policy if isinstance(policy, Mapping) else {}
        if (
            package.get("healthy") is not True
            or package.get("installable") is not True
            or package.get("release_ready") is not True
            or trust.get("status") != "release-ready"
            or policy.get("profile") != "authenticode-release"
            or policy.get("policy_digest") != trust_policy_digest
            or package.get("package", {}).get("twilight_version")
            != release.version
        ):
            raise UpdateError(
                "downloaded update is not a release-ready package matching metadata"
            )
        destination_path.mkdir()
        destination_owned = True
        for child in verified_stage.iterdir():
            child.replace(destination_path / child.name)
        verified_stage.rmdir()
        package = dict(package)
        package["root"] = str(destination_path)
        return _stage_document(
            current_version=current_version,
            started_at=started_at,
            status="staged",
            message=(
                "The update was downloaded, hash-checked, Authenticode verified, "
                "and staged without installation or launch."
            ),
            approvals=approvals,
            release=release,
            download={
                "archive_sha256": archive_sha256,
                "archive_bytes": archive_bytes,
                "github_digest_match": True,
            },
            trust_policy_digest=trust_policy_digest,
            expected_trust_policy_digest=expected_trust_policy_sha256,
            release_metadata_sha256=release_metadata_sha256,
            expected_release_metadata_sha256=(
                expected_release_metadata_sha256
            ),
            destination=str(destination_path),
            package=package,
            authenticated=discovery.authenticated,
            channel=discovery.channel,
        )
    except Exception:
        if destination_owned and destination_path.exists():
            shutil.rmtree(destination_path)
        raise
    finally:
        if temporary_root.exists():
            shutil.rmtree(temporary_root)


def write_update_json(
    document: Mapping[str, object],
    destination: str | Path,
) -> Path:
    validate_update_document(document)
    path = Path(destination).expanduser()
    if path.suffix.lower() != ".json":
        path = path.with_suffix(".json")
    if path.is_symlink():
        raise UpdateError("update report destination must not be a symbolic link")
    if path.exists():
        if not stat.S_ISREG(path.stat().st_mode):
            raise UpdateError("update report destination must be a regular file")
        try:
            existing = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise UpdateError(
                "existing update report is not replaceable TWILIGHT JSON"
            ) from exc
        if (
            not isinstance(existing, Mapping)
            or existing.get("document_type") != document.get("document_type")
            or existing.get("schema_version") != document.get("schema_version")
        ):
            raise UpdateError(
                "existing update report belongs to a different document contract"
            )
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        temporary.write_text(
            json.dumps(document, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        temporary.replace(path)
    finally:
        if temporary.exists():
            temporary.unlink()
    return path.resolve()


def _check_document(
    *,
    current_version: str,
    checked_at: str,
    status: str,
    message: str,
    discovery: UpdateDiscovery | None,
    network_approved: bool,
    channel: str,
) -> dict[str, object]:
    release = discovery.release if discovery is not None else None
    manual_download = discovery.manual_download if discovery is not None else None
    return {
        "document_type": UPDATE_CHECK_DOCUMENT_TYPE,
        "schema_version": UPDATE_CHECK_SCHEMA_VERSION,
        "checked_at": checked_at,
        "status": status,
        "message": message,
        "current_version": current_version,
        "channel": channel,
        "feed": {
            "repository": UPDATE_REPOSITORY,
            "url": UPDATE_RELEASES_API,
            "release_count": (
                discovery.release_count if discovery is not None else 0
            ),
            "latest_version": (
                discovery.latest_version if discovery is not None else None
            ),
            "authenticated": (
                discovery.authenticated if discovery is not None else False
            ),
        },
        "release": release.to_document() if release is not None else None,
        "manual_download": (
            manual_download.to_document() if manual_download is not None else None
        ),
        "approval": {
            "network_approved_for_this_run": network_approved,
            "stored_for_replay": False,
        },
        "boundary": _update_boundary(
            network_requested=network_approved,
            package_downloaded=False,
        ),
    }


def _stage_document(
    *,
    current_version: str,
    started_at: str,
    status: str,
    message: str,
    approvals: Mapping[str, object],
    release: UpdateRelease | None,
    download: Mapping[str, object] | None,
    trust_policy_digest: str | None,
    expected_trust_policy_digest: str | None = None,
    release_metadata_sha256: str | None = None,
    expected_release_metadata_sha256: str | None = None,
    destination: str | None,
    package: Mapping[str, object] | None,
    authenticated: bool,
    channel: str,
) -> dict[str, object]:
    return {
        "document_type": UPDATE_STAGE_DOCUMENT_TYPE,
        "schema_version": UPDATE_STAGE_SCHEMA_VERSION,
        "started_at": started_at,
        "completed_at": _utc_now(),
        "status": status,
        "message": message,
        "current_version": current_version,
        "channel": channel,
        "feed": {
            "repository": UPDATE_REPOSITORY,
            "url": UPDATE_RELEASES_API,
            "authenticated": authenticated,
        },
        "release": release.to_document() if release is not None else None,
        "download": dict(download) if download is not None else None,
        "trust_policy_digest": trust_policy_digest,
        "expected_trust_policy_digest": expected_trust_policy_digest,
        "release_metadata_sha256": release_metadata_sha256,
        "expected_release_metadata_sha256": (
            expected_release_metadata_sha256
        ),
        "destination": destination,
        "package": dict(package) if package is not None else None,
        "approval": dict(approvals),
        "boundary": _update_boundary(
            network_requested=(
                status != "blocked"
                and bool(approvals.get("network_approved_for_this_run"))
            ),
            package_downloaded=status == "staged",
        ),
    }


def validate_update_document(document: Mapping[str, object]) -> None:
    if not isinstance(document, Mapping):
        raise UpdateError("TWILIGHT update document must be an object")
    document_type = document.get("document_type")
    if document_type not in {
        UPDATE_CHECK_DOCUMENT_TYPE,
        UPDATE_STAGE_DOCUMENT_TYPE,
    }:
        raise UpdateError("TWILIGHT update document type is not recognized")
    schema_version = document.get("schema_version")
    if (
        document_type == UPDATE_CHECK_DOCUMENT_TYPE
        and schema_version not in SUPPORTED_UPDATE_CHECK_SCHEMAS
    ) or (
        document_type == UPDATE_STAGE_DOCUMENT_TYPE
        and schema_version not in SUPPORTED_UPDATE_STAGE_SCHEMAS
    ):
        raise UpdateError("TWILIGHT update document schema is unsupported")
    status = document.get("status")
    allowed_statuses = (
        {
            "blocked",
            "update-available",
            "manual-download",
            "no-compatible-release",
            "up-to-date",
        }
        if document_type == UPDATE_CHECK_DOCUMENT_TYPE
        else {"blocked", "up-to-date", "staged"}
    )
    if status not in allowed_statuses:
        raise UpdateError("TWILIGHT update document status is invalid")
    current_version = document.get("current_version")
    _validate_version(current_version)  # type: ignore[arg-type]
    approval = document.get("approval")
    boundary = document.get("boundary")
    if not isinstance(approval, Mapping) or not isinstance(boundary, Mapping):
        raise UpdateError("TWILIGHT update approval and boundary are required")
    if approval.get("stored_for_replay") is not False:
        raise UpdateError("TWILIGHT update approval must not be replayable")
    network_approved = approval.get("network_approved_for_this_run")
    if not isinstance(network_approved, bool):
        raise UpdateError("TWILIGHT update network approval is invalid")
    required_false = (
        "background_check_enabled",
        "automatic_install_performed",
        "privilege_escalation_requested",
        "application_launched",
        "analysis_target_executed",
        "credentials_stored",
        "approval_stored_for_replay",
        "github_metadata_is_publisher_signature",
        "asset_digest_alone_is_release_trust",
    )
    if any(boundary.get(field) is not False for field in required_false):
        raise UpdateError("TWILIGHT update safety boundary is inconsistent")
    if not isinstance(boundary.get("network_requested"), bool) or not isinstance(
        boundary.get("package_downloaded"), bool
    ):
        raise UpdateError("TWILIGHT update network boundary is invalid")
    if document_type == UPDATE_CHECK_DOCUMENT_TYPE:
        if boundary.get("network_requested") is not network_approved:
            raise UpdateError(
                "TWILIGHT update network approval boundary is inconsistent"
            )
    elif boundary.get("network_requested") is not (
        network_approved and status != "blocked"
    ):
        raise UpdateError(
            "TWILIGHT update network approval boundary is inconsistent"
        )
    if status == "blocked" and boundary.get("package_downloaded") is not False:
        raise UpdateError("a blocked update document cannot claim a download")
    if boundary.get("package_downloaded") is not (status == "staged"):
        raise UpdateError("TWILIGHT update download boundary is inconsistent")
    feed = document.get("feed")
    if (
        not isinstance(feed, Mapping)
        or feed.get("repository") != UPDATE_REPOSITORY
        or feed.get("url") != UPDATE_RELEASES_API
        or not isinstance(feed.get("authenticated"), bool)
    ):
        raise UpdateError("TWILIGHT update feed evidence is invalid")
    channel = document.get("channel")
    if channel not in {"stable", "prerelease"}:
        raise UpdateError("TWILIGHT update channel evidence is invalid")
    if document_type == UPDATE_CHECK_DOCUMENT_TYPE:
        release_count = feed.get("release_count")
        latest_version = feed.get("latest_version")
        if (
            isinstance(release_count, bool)
            or not isinstance(release_count, int)
            or not 0 <= release_count <= MAX_RELEASE_COUNT
        ):
            raise UpdateError("TWILIGHT update release count is invalid")
        if latest_version is not None:
            _validate_version(latest_version)  # type: ignore[arg-type]
        if (status == "blocked") is not (network_approved is False):
            raise UpdateError("TWILIGHT update check approval status is inconsistent")
        if boundary.get("package_downloaded") is not False:
            raise UpdateError("TWILIGHT update check cannot claim a package download")
    manual_download = document.get("manual_download")
    if status == "manual-download":
        version = (
            manual_download.get("version") if isinstance(manual_download, Mapping)
            else None
        )
        if (
            schema_version != UPDATE_CHECK_SCHEMA_VERSION
            or channel != "prerelease"
            or (UPDATE_FEED_REQUIRES_TOKEN and feed.get("authenticated") is not True)
            or not isinstance(version, str)
            or not _is_prerelease(version)
            or feed.get("latest_version") != version
            or compare_versions(version, str(current_version)) <= 0
            or manual_download != ManualUpdate(version).to_document()
        ):
            raise UpdateError("TWILIGHT manual download evidence is invalid")
    elif manual_download is not None:
        raise UpdateError(
            "TWILIGHT update status must not include manual download evidence"
        )
    if document_type == UPDATE_STAGE_DOCUMENT_TYPE:
        approval_fields = [
            "download_approved_for_this_run",
            "package_trust_approved_for_this_run",
        ]
        if schema_version == UPDATE_STAGE_SCHEMA_VERSION:
            approval_fields.append(
                "package_revocation_network_approved_for_this_run"
            )
        for field in approval_fields:
            if not isinstance(approval.get(field), bool):
                raise UpdateError(f"TWILIGHT update approval {field} is invalid")
        expected = document.get("expected_trust_policy_digest")
        observed = document.get("trust_policy_digest")
        expected_release_metadata = document.get(
            "expected_release_metadata_sha256"
        )
        observed_release_metadata = document.get(
            "release_metadata_sha256"
        )
        if status == "staged":
            if (
                not isinstance(expected, str)
                or _SHA256_RE.fullmatch(expected) is None
                or observed != expected
                or boundary.get("package_downloaded") is not True
            ):
                raise UpdateError(
                    "staged update evidence lacks an independently pinned Trust Policy"
                )
            if schema_version == UPDATE_STAGE_SCHEMA_VERSION and (
                not isinstance(expected_release_metadata, str)
                or _SHA256_RE.fullmatch(expected_release_metadata) is None
                or observed_release_metadata != expected_release_metadata
            ):
                raise UpdateError(
                    "staged update evidence lacks the reviewed Release Metadata pin"
                )
            if not all(
                approval.get(field) is True
                for field in (
                    "network_approved_for_this_run",
                    "download_approved_for_this_run",
                    "package_trust_approved_for_this_run",
                    *(
                        ("package_revocation_network_approved_for_this_run",)
                        if schema_version == UPDATE_STAGE_SCHEMA_VERSION
                        else ()
                    ),
                )
            ):
                raise UpdateError("staged update evidence lacks fresh approvals")
            if not isinstance(document.get("download"), Mapping) or not isinstance(
                document.get("package"), Mapping
            ):
                raise UpdateError("staged update evidence lacks package verification")
            if (
                not isinstance(document.get("destination"), str)
                or not document.get("destination")
            ):
                raise UpdateError("staged update evidence lacks its destination")
            package = document["package"]
            trust = package.get("trust") if isinstance(package, Mapping) else None
            policy = trust.get("policy") if isinstance(trust, Mapping) else None
            if (
                package.get("healthy") is not True
                or package.get("installable") is not True
                or package.get("release_ready") is not True
                or not isinstance(trust, Mapping)
                or trust.get("status") != "release-ready"
                or not isinstance(policy, Mapping)
                or policy.get("profile") != "authenticode-release"
                or policy.get("policy_digest") != expected
            ):
                raise UpdateError("staged update package trust evidence is inconsistent")
        elif (
            expected is not None
            or observed is not None
            or expected_release_metadata is not None
            or observed_release_metadata is not None
        ):
            raise UpdateError(
                "non-staged update evidence must not claim a Trust Policy or Release Metadata match"
            )

    release = document.get("release")
    release_required = status in {"update-available", "staged"}
    if release_required:
        if not isinstance(release, Mapping):
            raise UpdateError("TWILIGHT update release evidence is required")
        _validate_release_document(
            release,
            require_metadata_digest=schema_version != "1.0",
        )
        if release.get("prerelease") is True and channel != "prerelease":
            raise UpdateError("TWILIGHT prerelease is outside the selected channel")
        if compare_versions(str(release["version"]), str(current_version)) <= 0:
            raise UpdateError("TWILIGHT update release is not newer than the running version")
        if document_type == UPDATE_CHECK_DOCUMENT_TYPE:
            feed = document["feed"]
            if feed.get("latest_version") != release.get("version"):
                raise UpdateError("TWILIGHT update feed and release versions differ")
        else:
            download = document.get("download")
            package_asset = release.get("package")
            package = document.get("package")
            packaged_identity = (
                package.get("package") if isinstance(package, Mapping) else None
            )
            if (
                not isinstance(download, Mapping)
                or not isinstance(package_asset, Mapping)
                or download.get("archive_sha256") != package_asset.get("sha256")
                or download.get("archive_bytes") != package_asset.get("bytes")
                or download.get("github_digest_match") is not True
                or not isinstance(packaged_identity, Mapping)
                or packaged_identity.get("twilight_version") != release.get("version")
            ):
                raise UpdateError("TWILIGHT staged package does not match its release")
    elif release is not None:
        raise UpdateError("TWILIGHT update status must not include a release")


def _validate_release_document(
    release: Mapping[str, object],
    *,
    require_metadata_digest: bool,
) -> None:
    if release.get("repository") != UPDATE_REPOSITORY:
        raise UpdateError("TWILIGHT update release repository is invalid")
    release_id = release.get("release_id")
    version = release.get("version")
    tag = release.get("tag")
    prerelease = release.get("prerelease")
    published_at = release.get("published_at")
    if isinstance(release_id, bool) or not isinstance(release_id, int) or release_id < 1:
        raise UpdateError("TWILIGHT update release id is invalid")
    _validate_version(version)  # type: ignore[arg-type]
    if tag != f"v{version}" or prerelease is not _is_prerelease(str(version)):
        raise UpdateError("TWILIGHT update release version identity is inconsistent")
    if published_at is not None and (
        not isinstance(published_at, str)
        or not published_at
        or len(published_at) > 128
    ):
        raise UpdateError("TWILIGHT update release publication time is invalid")
    package_name = f"Twilight-windows-x64-{version}.zip"
    _validate_release_asset_document(
        release.get("package"),
        tag=str(tag),
        expected_name=package_name,
        maximum=MAX_ARCHIVE_BYTES,
    )
    _validate_release_asset_document(
        release.get("trust_digest"),
        tag=str(tag),
        expected_name=f"{package_name}.trust-policy.sha256",
        maximum=MAX_TRUST_DIGEST_BYTES,
    )
    if require_metadata_digest:
        digest = release.get("release_metadata_sha256")
        if (
            not isinstance(digest, str)
            or _SHA256_RE.fullmatch(digest) is None
            or digest != _release_metadata_digest(release)
        ):
            raise UpdateError("TWILIGHT release metadata continuity digest is invalid")


def _release_metadata_digest(release: Mapping[str, object]) -> str:
    def asset_document(field: str) -> dict[str, object]:
        asset = release.get(field)
        if not isinstance(asset, Mapping):
            raise UpdateError("TWILIGHT release metadata asset is invalid")
        return {
            key: asset.get(key)
            for key in ("name", "url", "browser_url", "bytes", "sha256")
        }

    canonical = {
        "repository": release.get("repository"),
        "release_id": release.get("release_id"),
        "tag": release.get("tag"),
        "version": release.get("version"),
        "prerelease": release.get("prerelease"),
        "published_at": release.get("published_at"),
        "package": asset_document("package"),
        "trust_digest": asset_document("trust_digest"),
    }
    payload = json.dumps(
        canonical,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _validate_release_asset_document(
    asset: object,
    *,
    tag: str,
    expected_name: str,
    maximum: int,
) -> None:
    if not isinstance(asset, Mapping) or asset.get("name") != expected_name:
        raise UpdateError(f"TWILIGHT update release asset {expected_name} is invalid")
    size = asset.get("bytes")
    digest = asset.get("sha256")
    url = asset.get("url")
    browser_url = asset.get("browser_url")
    if (
        isinstance(size, bool)
        or not isinstance(size, int)
        or not 1 <= size <= maximum
        or not isinstance(digest, str)
        or _SHA256_RE.fullmatch(digest) is None
        or not isinstance(url, str)
        or not isinstance(browser_url, str)
    ):
        raise UpdateError(f"TWILIGHT update release asset {expected_name} is invalid")
    _validate_update_url(url)
    _validate_update_url(browser_url)
    parsed_api = urllib.parse.urlsplit(url)
    parsed = urllib.parse.urlsplit(browser_url)
    api_prefix = f"/repos/{UPDATE_REPOSITORY}/releases/assets/"
    expected_path = (
        f"/{UPDATE_REPOSITORY}/releases/download/"
        f"{urllib.parse.quote(tag, safe='')}/"
        f"{urllib.parse.quote(expected_name, safe='')}"
    )
    asset_id = parsed_api.path.removeprefix(api_prefix)
    if (
        parsed_api.hostname != "api.github.com"
        or not parsed_api.path.startswith(api_prefix)
        or not asset_id.isdecimal()
        or int(asset_id) < 1
        or parsed_api.query
        or parsed.hostname != "github.com"
        or parsed.path != expected_path
        or parsed.query
    ):
        raise UpdateError(f"TWILIGHT update release asset {expected_name} path is invalid")


def _update_boundary(
    *,
    network_requested: bool,
    package_downloaded: bool,
) -> dict[str, object]:
    return {
        "network_requested": network_requested,
        "package_downloaded": package_downloaded,
        "background_check_enabled": False,
        "automatic_install_performed": False,
        "privilege_escalation_requested": False,
        "application_launched": False,
        "analysis_target_executed": False,
        "credentials_stored": False,
        "approval_stored_for_replay": False,
        "github_metadata_is_publisher_signature": False,
        "asset_digest_alone_is_release_trust": False,
    }


def _request(
    url: str,
    *,
    accept: str,
    token: str | None = None,
) -> urllib.request.Request:
    headers = {
        "Accept": accept,
        "User-Agent": "TWILIGHT-Update/0.1",
        "X-GitHub-Api-Version": "2026-03-10",
    }
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    return urllib.request.Request(
        url,
        headers=headers,
    )


def _validate_update_url(url: str) -> None:
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise UpdateError("invalid update URL") from exc
    if (
        parsed.scheme != "https"
        or parsed.hostname not in _ALLOWED_HOSTS
        or port not in (None, 443)
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
    ):
        raise UpdateError("update URL is outside the fixed HTTPS allowlist")


def _validate_version(version: str) -> None:
    if not isinstance(version, str) or _VERSION_RE.fullmatch(version) is None:
        raise UpdateError(f"invalid TWILIGHT update version: {version!r}")
    compare_versions(version, version)


def _is_prerelease(version: str) -> bool:
    match = _VERSION_RE.fullmatch(version)
    return bool(match and match.group("stage"))


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()
