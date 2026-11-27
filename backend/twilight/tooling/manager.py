from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import tempfile
import uuid
import zipfile
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path, PurePosixPath
from typing import Any

from twilight.plugins.manifest import PluginManifest, PluginRuntime
from twilight.tooling.release import GitHubReleaseClient, ReleaseAsset
from twilight.tooling.spec import ToolInstallationSpec, ToolSpecError, current_platform_key


class ToolManagerError(RuntimeError):
    """Raised when a managed tool cannot be installed or verified safely."""


class InstallStatus(str, Enum):
    INSTALLED = "installed"
    ALREADY_INSTALLED = "already_installed"
    BLOCKED = "blocked"


@dataclass(frozen=True, slots=True)
class ToolInstallResult:
    plugin_id: str
    tool_version: str
    platform: str
    status: InstallStatus
    message: str
    install_directory: str | None = None
    executable: str | None = None
    asset_sha256: str | None = None
    verified: bool = False

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        return data


@dataclass(frozen=True, slots=True)
class ToolVerificationResult:
    plugin_id: str
    tool_version: str
    platform: str
    valid: bool
    message: str
    executable: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def default_tool_root() -> Path:
    explicit = os.getenv("TWILIGHT_TOOL_ROOT")
    if explicit:
        return Path(explicit).expanduser().resolve()
    if os.name == "nt":
        local_app_data = os.getenv("LOCALAPPDATA")
        if local_app_data:
            return (Path(local_app_data) / "TWILIGHT" / "tools").resolve()
    return (Path.home() / ".twilight" / "tools").resolve()


class ToolStore:
    def __init__(self, root: str | os.PathLike[str] | None = None) -> None:
        self.root = Path(root).expanduser().resolve() if root else default_tool_root()

    def install_directory(
        self,
        spec: ToolInstallationSpec,
        platform_key: str,
    ) -> Path:
        return self.root / spec.plugin_id / spec.tool_version / platform_key

    def resolve(
        self,
        plugin: PluginManifest,
        *,
        platform_key: str | None = None,
    ) -> str | None:
        try:
            spec = ToolInstallationSpec.from_manifest(plugin)
            platform_value = platform_key or current_platform_key()
            spec.asset_for(platform_value)
            record = self._record(spec, platform_value)
            executable = _record_executable(record, self.install_directory(spec, platform_value))
            expected = record.get("executable_sha256")
            if not isinstance(expected, str) or _sha256_file(executable) != expected:
                return None
            return str(executable)
        except (OSError, ValueError, ToolSpecError, ToolManagerError):
            return None

    def status(
        self,
        plugin: PluginManifest,
        *,
        platform_key: str | None = None,
    ) -> tuple[str, str | None]:
        try:
            spec = ToolInstallationSpec.from_manifest(plugin)
            platform_value = platform_key or current_platform_key()
            spec.asset_for(platform_value)
        except ToolSpecError as exc:
            return "unsupported", str(exc)
        install_directory = self.install_directory(spec, platform_value)
        if not install_directory.exists():
            return "not_installed", None
        executable = self.resolve(plugin, platform_key=platform_value)
        if executable is None:
            return "invalid", "install record or executable hash did not verify"
        return "installed", executable

    def verify(
        self,
        plugin: PluginManifest,
        *,
        platform_key: str | None = None,
    ) -> ToolVerificationResult:
        spec = ToolInstallationSpec.from_manifest(plugin)
        platform_value = platform_key or current_platform_key()
        spec.asset_for(platform_value)
        install_directory = self.install_directory(spec, platform_value)
        try:
            record = self._record(spec, platform_value)
            executable = _record_executable(record, install_directory)
            files = record.get("files")
            if not isinstance(files, dict) or not files:
                raise ToolManagerError("install record has no file hash inventory")
            for relative, expected in files.items():
                path = _safe_record_path(install_directory, relative)
                if not path.is_file():
                    raise ToolManagerError(f"installed file is missing: {relative}")
                if not isinstance(expected, str) or _sha256_file(path) != expected:
                    raise ToolManagerError(f"installed file hash mismatch: {relative}")
            return ToolVerificationResult(
                plugin.id,
                spec.tool_version,
                platform_value,
                True,
                f"{len(files)} installed files matched the recorded SHA-256 values",
                str(executable),
            )
        except (OSError, ValueError, ToolManagerError) as exc:
            return ToolVerificationResult(
                plugin.id,
                spec.tool_version,
                platform_value,
                False,
                str(exc),
            )

    def _record(self, spec: ToolInstallationSpec, platform_key: str) -> dict[str, Any]:
        record_path = self.install_directory(spec, platform_key) / "install.json"
        try:
            document = json.loads(record_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ToolManagerError(f"cannot read install record: {exc}") from exc
        if not isinstance(document, dict):
            raise ToolManagerError("install record root must be an object")
        expected = {
            "schema_version": "1.0",
            "plugin_id": spec.plugin_id,
            "tool_version": spec.tool_version,
            "platform": platform_key,
            "source_repository": spec.repository,
            "source_tag": spec.tag,
        }
        for key, value in expected.items():
            if document.get(key) != value:
                raise ToolManagerError(f"install record {key} does not match the manifest")
        return document


class ToolInstaller:
    def __init__(
        self,
        root: str | os.PathLike[str] | None = None,
        *,
        release_client: GitHubReleaseClient | None = None,
        max_extracted_bytes: int = 1024 * 1024 * 1024,
        max_members: int = 20_000,
    ) -> None:
        self.store = ToolStore(root)
        self.release_client = release_client or GitHubReleaseClient()
        self.max_extracted_bytes = max_extracted_bytes
        self.max_members = max_members

    def install(
        self,
        plugin: PluginManifest,
        *,
        approve_download: bool = False,
        allow_unverified: bool = False,
        platform_key: str | None = None,
    ) -> ToolInstallResult:
        if plugin.runtime is not PluginRuntime.HOST:
            raise ToolManagerError(
                "non-host plugin tools must be provisioned inside the declared WSL2 "
                "distribution, immutable Docker image, or VM snapshot"
            )
        spec = ToolInstallationSpec.from_manifest(plugin)
        platform_value = platform_key or current_platform_key()
        asset_spec = spec.asset_for(platform_value)
        install_directory = self.store.install_directory(spec, platform_value)

        installed = self.store.resolve(plugin, platform_key=platform_value)
        if installed:
            return ToolInstallResult(
                plugin.id,
                spec.tool_version,
                platform_value,
                InstallStatus.ALREADY_INSTALLED,
                "the pinned tool version is already installed and its executable hash is valid",
                str(install_directory),
                installed,
                verified=True,
            )
        if install_directory.exists():
            raise ToolManagerError(
                f"an invalid or partial installation already exists: {install_directory}; "
                "preserve it for inspection and remove it explicitly before reinstalling"
            )
        if not approve_download:
            return ToolInstallResult(
                plugin.id,
                spec.tool_version,
                platform_value,
                InstallStatus.BLOCKED,
                "network download requires explicit --approve-download",
            )

        asset = self.release_client.resolve(spec, asset_spec)
        if asset.sha256 is None and not allow_unverified:
            raise ToolManagerError(
                "the pinned GitHub release asset has no SHA-256 digest; installation is blocked. "
                "Use --allow-unverified only after manually validating the upstream asset."
            )

        self.store.root.mkdir(parents=True, exist_ok=True)
        staging = Path(
            tempfile.mkdtemp(prefix=f".install-{plugin.id}-{uuid.uuid4().hex[:8]}-", dir=self.store.root)
        )
        archive_path = staging / "asset.zip"
        extract_root = staging / "payload"
        try:
            actual_sha256, _ = self.release_client.download(asset, archive_path)
            if asset.sha256 is not None and actual_sha256 != asset.sha256:
                raise ToolManagerError(
                    f"release asset SHA-256 mismatch: expected {asset.sha256}, got {actual_sha256}"
                )
            files = _safe_extract_zip(
                archive_path,
                extract_root,
                max_extracted_bytes=self.max_extracted_bytes,
                max_members=self.max_members,
            )
            executable_matches = [
                path
                for path in extract_root.glob(asset_spec.executable_glob)
                if path.is_file()
            ]
            if len(executable_matches) != 1:
                raise ToolManagerError(
                    f"expected exactly one executable matching {asset_spec.executable_glob}; "
                    f"found {len(executable_matches)}"
                )
            executable = executable_matches[0]
            if os.name != "nt":
                executable.chmod(executable.stat().st_mode | stat.S_IXUSR)
            executable_relative = executable.relative_to(extract_root).as_posix()
            executable_sha256 = _sha256_file(executable)
            files[executable_relative] = executable_sha256
            record = {
                "schema_version": "1.0",
                "plugin_id": plugin.id,
                "plugin_manifest_version": plugin.version,
                "tool_version": spec.tool_version,
                "platform": platform_value,
                "source_repository": spec.repository,
                "source_tag": spec.tag,
                "license": spec.license,
                "release_asset": asset.name,
                "release_asset_url": asset.url,
                "release_asset_sha256": actual_sha256,
                "upstream_sha256": asset.sha256,
                "verified": asset.sha256 is not None,
                "installed_at": datetime.now(timezone.utc).isoformat(),
                "executable": executable_relative,
                "executable_sha256": executable_sha256,
                "files": dict(sorted(files.items())),
            }
            (extract_root / "install.json").write_text(
                json.dumps(record, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            install_directory.parent.mkdir(parents=True, exist_ok=True)
            os.replace(extract_root, install_directory)
            installed_executable = install_directory / executable_relative
            return ToolInstallResult(
                plugin.id,
                spec.tool_version,
                platform_value,
                InstallStatus.INSTALLED,
                "tool installed from the pinned GitHub release",
                str(install_directory),
                str(installed_executable),
                actual_sha256,
                asset.sha256 is not None,
            )
        except (OSError, zipfile.BadZipFile, ToolManagerError) as exc:
            if isinstance(exc, ToolManagerError):
                raise
            raise ToolManagerError(f"tool installation failed: {exc}") from exc
        finally:
            shutil.rmtree(staging, ignore_errors=True)


def _safe_extract_zip(
    archive_path: Path,
    destination: Path,
    *,
    max_extracted_bytes: int,
    max_members: int,
) -> dict[str, str]:
    destination.mkdir(parents=True, exist_ok=False)
    hashes: dict[str, str] = {}
    seen: set[str] = set()
    extracted = 0
    with zipfile.ZipFile(archive_path) as archive:
        members = archive.infolist()
        if len(members) > max_members:
            raise ToolManagerError(f"ZIP contains more than {max_members} members")
        declared_size = sum(member.file_size for member in members)
        if declared_size > max_extracted_bytes:
            raise ToolManagerError("ZIP declared uncompressed size exceeds the extraction limit")
        for member in members:
            raw_name = member.filename.replace("\\", "/")
            pure_path = PurePosixPath(raw_name)
            parts = tuple(part for part in pure_path.parts if part not in {"", "."})
            if (
                not parts
                or pure_path.is_absolute()
                or any(part == ".." for part in parts)
                or any(_unsafe_windows_part(part) for part in parts)
                or "\x00" in raw_name
            ):
                raise ToolManagerError(f"unsafe ZIP member path: {member.filename}")
            collision_key = "/".join(parts).casefold()
            if collision_key in seen:
                raise ToolManagerError(f"duplicate or case-colliding ZIP path: {member.filename}")
            seen.add(collision_key)
            file_type = (member.external_attr >> 16) & 0o170000
            if file_type == stat.S_IFLNK:
                raise ToolManagerError(f"ZIP symbolic links are not allowed: {member.filename}")
            if member.flag_bits & 0x1:
                raise ToolManagerError(f"encrypted ZIP members are not allowed: {member.filename}")
            target = destination.joinpath(*parts)
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if file_type not in {0, stat.S_IFREG}:
                raise ToolManagerError(f"unsupported ZIP member type: {member.filename}")
            target.parent.mkdir(parents=True, exist_ok=True)
            digest = hashlib.sha256()
            with archive.open(member) as source, target.open("xb") as output:
                while chunk := source.read(1024 * 1024):
                    extracted += len(chunk)
                    if extracted > max_extracted_bytes:
                        raise ToolManagerError("ZIP extraction exceeded the byte limit")
                    digest.update(chunk)
                    output.write(chunk)
            hashes["/".join(parts)] = digest.hexdigest()
    if not hashes:
        raise ToolManagerError("ZIP did not contain any regular files")
    return hashes


def _record_executable(record: dict[str, Any], install_directory: Path) -> Path:
    relative = record.get("executable")
    path = _safe_record_path(install_directory, relative)
    if not path.is_file():
        raise ToolManagerError("recorded executable is missing")
    return path


def _unsafe_windows_part(part: str) -> bool:
    if ":" in part or part.endswith((" ", ".")):
        return True
    device = part.split(".", 1)[0].casefold()
    reserved = {"con", "prn", "aux", "nul"}
    reserved.update(f"com{index}" for index in range(1, 10))
    reserved.update(f"lpt{index}" for index in range(1, 10))
    return device in reserved


def _safe_record_path(root: Path, relative: object) -> Path:
    if not isinstance(relative, str) or not relative:
        raise ToolManagerError("install record contains an invalid relative path")
    pure_path = PurePosixPath(relative)
    if pure_path.is_absolute() or any(
        part in {"", ".", ".."} or _unsafe_windows_part(part) for part in pure_path.parts
    ):
        raise ToolManagerError("install record path escapes the installation directory")
    path = root.joinpath(*pure_path.parts).resolve()
    try:
        path.relative_to(root.resolve())
    except ValueError as exc:
        raise ToolManagerError("install record path escapes the installation directory") from exc
    return path


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()
