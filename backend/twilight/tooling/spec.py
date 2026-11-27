from __future__ import annotations

import platform
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from twilight.plugins.manifest import PluginManifest


class ToolSpecError(ValueError):
    """Raised when installation metadata is incomplete or unsafe."""


_TAG_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
_ASSET_NAME_PATTERN = re.compile(r"^[^/\\\x00]{1,255}$")
_REPOSITORY_PART_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_PLATFORM_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


@dataclass(frozen=True, slots=True)
class PlatformAssetSpec:
    asset_name: str
    executable_glob: str


@dataclass(frozen=True, slots=True)
class ToolInstallationSpec:
    plugin_id: str
    tool_version: str
    repository: str
    owner: str
    repo: str
    tag: str
    license: str
    assets: dict[str, PlatformAssetSpec]

    @classmethod
    def from_manifest(cls, plugin: PluginManifest) -> "ToolInstallationSpec":
        data = plugin.installation
        if data.get("kind") != "github-release":
            raise ToolSpecError(
                f"{plugin.id} does not declare a supported github-release installation"
            )
        repository = _required_string(data, "source_repository")
        parsed = urlsplit(repository)
        path_parts = tuple(part for part in parsed.path.split("/") if part)
        if (
            parsed.scheme != "https"
            or parsed.hostname != "github.com"
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or len(path_parts) != 2
        ):
            raise ToolSpecError("source_repository must be https://github.com/<owner>/<repo>")
        owner, repo = path_parts
        if repo.endswith(".git"):
            repo = repo[:-4]
        if not owner or not repo:
            raise ToolSpecError("source_repository owner and repository cannot be empty")
        if not _REPOSITORY_PART_PATTERN.fullmatch(owner) or not _REPOSITORY_PART_PATTERN.fullmatch(
            repo
        ):
            raise ToolSpecError("source_repository owner or repository contains unsafe characters")

        tag = _required_string(data, "source_tag")
        if not _TAG_PATTERN.fullmatch(tag):
            raise ToolSpecError("source_tag contains unsupported characters")
        tool_version = _required_string(data, "tested_tool_version")
        if not _TAG_PATTERN.fullmatch(tool_version):
            raise ToolSpecError("tested_tool_version contains unsupported characters")
        license_name = _required_string(data, "license")

        raw_assets = data.get("assets")
        if not isinstance(raw_assets, dict) or not raw_assets:
            raise ToolSpecError("installation.assets must be a non-empty object")
        assets: dict[str, PlatformAssetSpec] = {}
        for platform_key, raw_asset in raw_assets.items():
            if not isinstance(platform_key, str) or not platform_key:
                raise ToolSpecError("installation.assets keys must be platform identifiers")
            if not _PLATFORM_PATTERN.fullmatch(platform_key):
                raise ToolSpecError(f"unsafe platform identifier: {platform_key}")
            if not isinstance(raw_asset, dict):
                raise ToolSpecError(f"installation.assets.{platform_key} must be an object")
            unknown = set(raw_asset) - {"asset_name", "executable_glob"}
            if unknown:
                raise ToolSpecError(
                    f"unknown installation.assets.{platform_key} fields: "
                    + ", ".join(sorted(unknown))
                )
            asset_name = _required_string(raw_asset, "asset_name")
            executable_glob = _required_string(raw_asset, "executable_glob")
            if not _ASSET_NAME_PATTERN.fullmatch(asset_name):
                raise ToolSpecError(f"unsafe release asset name: {asset_name}")
            normalized_glob = executable_glob.replace("\\", "/")
            if normalized_glob.startswith("/") or ".." in normalized_glob.split("/"):
                raise ToolSpecError(f"unsafe executable_glob: {executable_glob}")
            assets[platform_key] = PlatformAssetSpec(asset_name, normalized_glob)

        return cls(
            plugin_id=plugin.id,
            tool_version=tool_version,
            repository=f"https://github.com/{owner}/{repo}",
            owner=owner,
            repo=repo,
            tag=tag,
            license=license_name,
            assets=assets,
        )

    def asset_for(self, platform_key: str) -> PlatformAssetSpec:
        try:
            return self.assets[platform_key]
        except KeyError as exc:
            supported = ", ".join(sorted(self.assets))
            raise ToolSpecError(
                f"{self.plugin_id} does not provide an asset for {platform_key}; "
                f"supported: {supported}"
            ) from exc


def current_platform_key() -> str:
    system = platform.system().lower()
    system_name = {"windows": "windows", "linux": "linux", "darwin": "macos"}.get(
        system, system
    )
    machine = platform.machine().lower()
    architecture = {
        "amd64": "amd64",
        "x86_64": "amd64",
        "x64": "amd64",
        "arm64": "arm64",
        "aarch64": "arm64",
    }.get(machine, machine)
    return f"{system_name}-{architecture}"


def _required_string(data: dict, key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ToolSpecError(f"installation.{key} must be a non-empty string")
    return value.strip()
