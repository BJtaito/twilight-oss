from __future__ import annotations

import hashlib
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from twilight.tooling.spec import PlatformAssetSpec, ToolInstallationSpec, ToolSpecError


class ReleaseClientError(OSError):
    """Raised when GitHub release metadata or an asset cannot be fetched safely."""


_ALLOWED_HOSTS = frozenset(
    {
        "api.github.com",
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    }
)
_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True, slots=True)
class ReleaseAsset:
    name: str
    url: str
    size: int
    sha256: str | None


class _SafeGitHubRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _validate_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class GitHubReleaseClient:
    def __init__(
        self,
        *,
        opener: Any | None = None,
        timeout_seconds: float = 30.0,
        max_metadata_bytes: int = 4 * 1024 * 1024,
        max_asset_bytes: int = 512 * 1024 * 1024,
    ) -> None:
        self.opener = opener or urllib.request.build_opener(_SafeGitHubRedirectHandler())
        self.timeout_seconds = timeout_seconds
        self.max_metadata_bytes = max_metadata_bytes
        self.max_asset_bytes = max_asset_bytes

    def resolve(
        self,
        spec: ToolInstallationSpec,
        asset_spec: PlatformAssetSpec,
    ) -> ReleaseAsset:
        tag = urllib.parse.quote(spec.tag, safe="")
        url = f"https://api.github.com/repos/{spec.owner}/{spec.repo}/releases/tags/{tag}"
        document = self._json(url)
        if document.get("tag_name") != spec.tag:
            raise ReleaseClientError("GitHub release tag did not match the pinned tag")
        if document.get("draft") is True:
            raise ReleaseClientError("draft GitHub releases cannot be installed")
        raw_assets = document.get("assets")
        if not isinstance(raw_assets, list):
            raise ReleaseClientError("GitHub release did not contain an asset list")
        matches = [
            item
            for item in raw_assets
            if isinstance(item, dict) and item.get("name") == asset_spec.asset_name
        ]
        if len(matches) != 1:
            raise ReleaseClientError(
                f"expected exactly one release asset named {asset_spec.asset_name}; "
                f"found {len(matches)}"
            )
        item = matches[0]
        download_url = item.get("browser_download_url")
        size = item.get("size")
        if not isinstance(download_url, str):
            raise ReleaseClientError("release asset has no browser_download_url")
        _validate_url(download_url)
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ReleaseClientError("release asset has an invalid size")
        if size > self.max_asset_bytes:
            raise ReleaseClientError(
                f"release asset exceeds the {self.max_asset_bytes} byte download limit"
            )
        digest = item.get("digest")
        sha256 = None
        if isinstance(digest, str) and digest.startswith("sha256:"):
            candidate = digest.removeprefix("sha256:").lower()
            if _SHA256_PATTERN.fullmatch(candidate):
                sha256 = candidate
        return ReleaseAsset(asset_spec.asset_name, download_url, size, sha256)

    def download(self, asset: ReleaseAsset, destination: Path) -> tuple[str, int]:
        _validate_url(asset.url)
        request = _request(asset.url, accept="application/octet-stream")
        digest = hashlib.sha256()
        written = 0
        try:
            with self.opener.open(request, timeout=self.timeout_seconds) as response:
                final_url = response.geturl()
                _validate_url(final_url)
                with destination.open("xb") as stream:
                    while chunk := response.read(1024 * 1024):
                        written += len(chunk)
                        if written > self.max_asset_bytes:
                            raise ReleaseClientError("release asset exceeded the download limit")
                        digest.update(chunk)
                        stream.write(chunk)
        except (OSError, urllib.error.URLError) as exc:
            raise ReleaseClientError(f"could not download release asset: {exc}") from exc
        if written != asset.size:
            raise ReleaseClientError(
                f"release asset size mismatch: expected {asset.size}, downloaded {written}"
            )
        return digest.hexdigest(), written

    def _json(self, url: str) -> dict[str, Any]:
        _validate_url(url)
        request = _request(url, accept="application/vnd.github+json")
        try:
            with self.opener.open(request, timeout=self.timeout_seconds) as response:
                _validate_url(response.geturl())
                payload = response.read(self.max_metadata_bytes + 1)
        except (OSError, urllib.error.URLError) as exc:
            raise ReleaseClientError(f"could not read GitHub release metadata: {exc}") from exc
        if len(payload) > self.max_metadata_bytes:
            raise ReleaseClientError("GitHub release metadata exceeded the size limit")
        try:
            document = json.loads(payload.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise ReleaseClientError(f"invalid GitHub release metadata: {exc}") from exc
        if not isinstance(document, dict):
            raise ReleaseClientError("GitHub release metadata root must be an object")
        return document


def _request(url: str, *, accept: str) -> urllib.request.Request:
    return urllib.request.Request(
        url,
        headers={
            "Accept": accept,
            "User-Agent": "TWILIGHT-Tool-Manager/0.1",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )


def _validate_url(url: str) -> None:
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise ToolSpecError(f"invalid GitHub URL: {exc}") from exc
    if (
        parsed.scheme != "https"
        or parsed.hostname not in _ALLOWED_HOSTS
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ToolSpecError(f"URL is outside the GitHub download allowlist: {url}")
