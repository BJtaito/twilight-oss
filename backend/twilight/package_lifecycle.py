from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import BinaryIO

from twilight.application_identity import (
    APPLICATION_ICON_METADATA,
    ApplicationIdentityError,
    load_application_identity,
)
from twilight.authenticode import TrustAdapter
from twilight.package_trust import (
    AUTHENTICODE_RELEASE_PROFILE,
    DEVELOPMENT_UNSIGNED_PROFILE,
    PACKAGE_TRUST_POLICY_NAME,
    PackageTrustPolicyError,
    assess_package_trust,
)


PACKAGE_MANIFEST_NAME = "PACKAGE_MANIFEST.json"
PACKAGE_MANIFEST_SCHEMA = "1.2"
SUPPORTED_PACKAGE_MANIFEST_SCHEMAS = frozenset({"1.0", "1.1", "1.2"})
PACKAGE_HEALTH_SCHEMA = "1.5"
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
MAX_PACKAGE_FILES = 50_000
MAX_ARCHIVE_BYTES = 4 * 1024 * 1024 * 1024
MAX_EXPANDED_BYTES = 8 * 1024 * 1024 * 1024
MAX_COMPRESSION_RATIO = 250
USER_DATA_DIRECTORIES = frozenset({"workspaces", "user-data"})
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_VERSION_RE = re.compile(
    r"^(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)\."
    r"(?P<patch>0|[1-9]\d*)(?:(?P<stage>a|b|rc)(?P<number>0|[1-9]\d*))?$"
)
_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{number}" for number in range(1, 10)),
        *(f"lpt{number}" for number in range(1, 10)),
    }
)


class PackageLifecycleError(ValueError):
    """Raised when a package cannot be verified, staged, or installed safely."""


def inspect_package(
    package_root: str | Path,
    *,
    verify_signatures: bool = False,
    approve_trust_verification: bool = False,
    approve_revocation_network: bool = False,
    expected_policy_sha256: str | None = None,
    authenticode_adapter: TrustAdapter | None = None,
) -> dict:
    root = _safe_package_root(package_root, must_exist=True)
    manifest_path = root / PACKAGE_MANIFEST_NAME
    manifest = _read_manifest(manifest_path)
    expected_rows = _validate_manifest(manifest)
    states: list[dict] = []
    expected_keys: set[str] = set()

    for row in expected_rows:
        relative = row["path"]
        expected_keys.add(relative.casefold())
        candidate = root.joinpath(*PurePosixPath(relative).parts)
        status = "verified"
        actual_size: int | None = None
        actual_sha256: str | None = None
        message = "size and SHA-256 match the package manifest"
        try:
            if not candidate.exists():
                status = "missing"
                message = "the manifest file is missing"
            elif candidate.is_symlink():
                status = "unreadable"
                message = "symbolic links and reparse-like links are not trusted package files"
            elif not candidate.is_file():
                status = "unreadable"
                message = "the manifest path is not a regular file"
            elif _has_symlink_parent(candidate, root):
                status = "unreadable"
                message = "a parent path is a symbolic link"
            else:
                actual_size = candidate.stat().st_size
                if actual_size != row["bytes"]:
                    status = "modified"
                    message = "the current size differs from the package manifest"
                actual_sha256 = _sha256_file(candidate)
                if actual_sha256 != row["sha256"]:
                    status = "modified"
                    message = "the current SHA-256 differs from the package manifest"
        except OSError as exc:
            status = "unreadable"
            message = f"the file could not be read: {type(exc).__name__}"

        states.append(
            {
                "path": relative,
                "status": status,
                "expected_bytes": row["bytes"],
                "actual_bytes": actual_size,
                "expected_sha256": row["sha256"],
                "actual_sha256": actual_sha256,
                "message": message,
            }
        )

    for relative, candidate in _walk_package_files(root):
        key = relative.casefold()
        first = relative.split("/", 1)[0].casefold()
        if key == PACKAGE_MANIFEST_NAME.casefold():
            continue
        if first in USER_DATA_DIRECTORIES:
            continue
        if key in expected_keys:
            continue
        states.append(
            {
                "path": relative,
                "status": "unexpected",
                "expected_bytes": None,
                "actual_bytes": _safe_file_size(candidate),
                "expected_sha256": None,
                "actual_sha256": None,
                "message": "the path is not declared by the package manifest",
            }
        )

    states.sort(key=lambda item: (item["status"] != "verified", item["path"].casefold()))
    counts = {
        status: sum(1 for row in states if row["status"] == status)
        for status in ("verified", "modified", "missing", "unexpected", "unreadable")
    }
    healthy = not any(
        counts[status]
        for status in ("modified", "missing", "unexpected", "unreadable")
    )
    application_identity = _assess_application_identity(
        root,
        manifest=manifest,
        states=states,
    )
    if application_identity["required"]:
        healthy = healthy and bool(application_identity["valid"])
    package_id = manifest.get("package_id") or manifest.get("package")
    try:
        trust = assess_package_trust(
            root,
            manifest=manifest,
            package_id=package_id,
            manifest_schema_version=manifest["schema_version"],
            manifest_rows=expected_rows,
            descriptor=manifest.get("trust_policy"),
            inventory_healthy=healthy,
            verify_signatures=verify_signatures,
            approve_trust_verification=approve_trust_verification,
            approve_revocation_network=approve_revocation_network,
            expected_policy_sha256=expected_policy_sha256,
            authenticode_adapter=authenticode_adapter,
        )
    except PackageTrustPolicyError as exc:
        trust = {
            "status": "trust-policy-invalid",
            "inventory_healthy": healthy,
            "installable": False,
            "release_ready": False,
            "message": str(exc),
            "policy": {
                "path": PACKAGE_TRUST_POLICY_NAME,
                "profile": (
                    manifest.get("trust_policy", {}).get("profile")
                    if isinstance(manifest.get("trust_policy"), dict)
                    else None
                ),
                "policy_id": None,
                "policy_digest": None,
                "file_sha256": None,
                "external_expected_sha256": expected_policy_sha256,
                "external_digest_match": False,
                "self_authenticating": False,
            },
            "publisher": {
                "identity_pinned": False,
                "subject": None,
                "leaf_certificate_sha256": None,
            },
            "inventory": {
                "expected_manifest_inventory_sha256": None,
                "actual_manifest_inventory_sha256": None,
                "manifest_inventory_match": False,
                "external_anchor_required": False,
            },
            "signature_verification": {
                "requested": verify_signatures,
                "fresh_approval_required": True,
                "approved_for_this_run": False,
                "network_approval_required": False,
                "network_approved_for_this_run": False,
                "stored_for_replay": False,
                "files": [],
            },
            "release_requirements": {},
            "boundary": {
                "inventory_hashes_are_publisher_authentication": False,
                "embedded_policy_is_trusted_without_external_anchor": False,
                "offline_trust_proves_not_revoked": False,
                "direct_revocation_server_contact_proven": False,
                "archive_transport_authenticated": False,
                "file_safety_claimed": False,
                "package_files_executed": False,
            },
        }
    return {
        "document_type": "twilight-package-health-report",
        "schema_version": PACKAGE_HEALTH_SCHEMA,
        "generated_at": _utc_now(),
        "package": {
            "id": package_id,
            "twilight_version": manifest["twilight_version"],
            "architecture": manifest["architecture"],
            "source_commit": manifest.get("source_commit"),
            "manifest_schema_version": manifest["schema_version"],
            "build_provenance": manifest.get("build_provenance"),
            "application_identity": application_identity,
        },
        "root": {
            "path": str(root),
            "manifest": str(manifest_path),
            "user_data_directories": sorted(USER_DATA_DIRECTORIES),
        },
        "healthy": healthy,
        "installable": bool(healthy and trust["installable"]),
        "release_ready": bool(healthy and trust["release_ready"]),
        "counts": counts,
        "files": states,
        "trust": trust,
        "boundary": (
            "Inventory health only compares local files with the package manifest. "
            "It is not publisher authentication. Release readiness is a separate trust-policy "
            "decision and an embedded policy is not trusted without its independent digest. "
            "Current-revocation evaluation requires separate network approval and may use valid Windows cache state; direct OCSP/CRL contact is not proven. "
            "Workspace and user-data directories remain outside package integrity."
        ),
    }


def write_package_health_json(report: dict, destination: str | Path) -> Path:
    path = Path(destination)
    if path.suffix.casefold() != ".json":
        path = path.with_suffix(".json")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        temporary.write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        temporary.replace(path)
    finally:
        if temporary.exists():
            temporary.unlink()
    return path.resolve()


def stage_package_archive(
    archive_path: str | Path,
    destination: str | Path,
    *,
    verify_signatures: bool = False,
    approve_trust_verification: bool = False,
    approve_revocation_network: bool = False,
    expected_policy_sha256: str | None = None,
    authenticode_adapter: TrustAdapter | None = None,
) -> dict:
    archive = Path(archive_path).expanduser().resolve()
    if not archive.is_file() or archive.is_symlink():
        raise PackageLifecycleError("package archive must be an existing regular ZIP file")
    if archive.stat().st_size > MAX_ARCHIVE_BYTES:
        raise PackageLifecycleError("package archive exceeds the 4 GiB safety limit")

    destination_path = _safe_new_destination(destination)
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination_path.parent / (
        f".{destination_path.name}.twilight-stage-{uuid.uuid4().hex}"
    )
    temporary.mkdir()
    try:
        with zipfile.ZipFile(archive) as package_zip:
            members, prefix = _validate_archive(package_zip)
            for info, relative in members:
                if info.is_dir():
                    continue
                target = temporary.joinpath(*PurePosixPath(relative).parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                with package_zip.open(info, "r") as source, target.open("xb") as output:
                    _copy_bounded(source, output, info.file_size)
        report = inspect_package(
            temporary,
            verify_signatures=verify_signatures,
            approve_trust_verification=approve_trust_verification,
            approve_revocation_network=approve_revocation_network,
            expected_policy_sha256=expected_policy_sha256,
            authenticode_adapter=authenticode_adapter,
        )
        if not report["healthy"]:
            raise PackageLifecycleError(
                "staged package failed manifest verification: "
                f"{_failure_summary(report)}"
            )
        temporary.rename(destination_path)
    except Exception:
        if temporary.exists():
            shutil.rmtree(temporary)
        raise

    try:
        report = inspect_package(
            destination_path,
            verify_signatures=verify_signatures,
            approve_trust_verification=approve_trust_verification,
            approve_revocation_network=approve_revocation_network,
            expected_policy_sha256=expected_policy_sha256,
            authenticode_adapter=authenticode_adapter,
        )
    except Exception:
        if destination_path.exists():
            shutil.rmtree(destination_path)
        raise
    report["staging"] = {
        "archive": str(archive),
        "destination": str(destination_path),
        "archive_sha256": _sha256_file(archive),
        "archive_root_prefix": prefix,
        "executed": False,
    }
    return report


def install_verified_package(
    source_root: str | Path,
    install_root: str | Path,
    *,
    allow_same_version: bool = False,
    allow_downgrade: bool = False,
    verify_signatures: bool = False,
    approve_trust_verification: bool = False,
    approve_revocation_network: bool = False,
    expected_policy_sha256: str | None = None,
    authenticode_adapter: TrustAdapter | None = None,
) -> dict:
    source = _safe_package_root(source_root, must_exist=True)
    destination = _safe_install_root(install_root)
    if _paths_overlap(source, destination):
        raise PackageLifecycleError(
            "source package and installation directory must not contain each other"
        )

    inspection_options = {
        "verify_signatures": verify_signatures,
        "approve_trust_verification": approve_trust_verification,
        "approve_revocation_network": approve_revocation_network,
        "expected_policy_sha256": expected_policy_sha256,
        "authenticode_adapter": authenticode_adapter,
    }
    source_report = inspect_package(source, **inspection_options)
    if not source_report["healthy"]:
        raise PackageLifecycleError(
            "source package failed manifest verification: "
            f"{_failure_summary(source_report)}"
        )
    if not source_report["installable"]:
        raise PackageLifecycleError(
            "source package is not installable under its trust policy: "
            f"{source_report['trust']['status']} · {source_report['trust']['message']}"
        )
    source_version = source_report["package"]["twilight_version"]

    existing_report: dict | None = None
    existing_version: str | None = None
    if destination.exists():
        if destination.is_symlink() or not destination.is_dir():
            raise PackageLifecycleError(
                "existing installation must be a regular directory, not a link"
            )
        existing_report = inspect_package(destination, **inspection_options)
        if not existing_report["healthy"]:
            raise PackageLifecycleError(
                "existing installation is not healthy; preserve and inspect it before updating: "
                f"{_failure_summary(existing_report)}"
            )
        existing_version = existing_report["package"]["twilight_version"]
        comparison = compare_versions(source_version, existing_version)
        if comparison < 0 and not allow_downgrade:
            raise PackageLifecycleError(
                f"downgrade from {existing_version} to {source_version} is blocked"
            )
        if comparison == 0 and not allow_same_version:
            raise PackageLifecycleError(
                f"version {source_version} is already installed; same-version replacement is blocked"
            )

    destination.parent.mkdir(parents=True, exist_ok=True)
    stage = destination.parent / f".{destination.name}.twilight-install-{uuid.uuid4().hex}"
    backup: Path | None = None
    failed_replacement: Path | None = None
    preserved_data: list[str] = []
    _copy_declared_package(source, stage)
    stage_report = inspect_package(stage, **inspection_options)
    if not stage_report["healthy"]:
        shutil.rmtree(stage)
        raise PackageLifecycleError(
            "copied installation stage failed verification: "
            f"{_failure_summary(stage_report)}"
        )
    if not stage_report["installable"]:
        shutil.rmtree(stage)
        raise PackageLifecycleError(
            "copied installation stage failed trust-policy verification"
        )

    try:
        if destination.exists():
            backup = destination.parent / (
                f"{destination.name}.previous-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-"
                f"{uuid.uuid4().hex[:8]}"
            )
            destination.rename(backup)
        stage.rename(destination)
        if backup is not None:
            for directory_name in sorted(USER_DATA_DIRECTORIES):
                previous_data = backup / directory_name
                if not previous_data.exists():
                    continue
                if previous_data.is_symlink() or not previous_data.is_dir():
                    raise PackageLifecycleError(
                        f"refusing to move linked or non-directory user data: {directory_name}"
                    )
                current_data = destination / directory_name
                if current_data.exists():
                    raise PackageLifecycleError(
                        f"new package unexpectedly occupies user-data path: {directory_name}"
                    )
                previous_data.rename(current_data)
                preserved_data.append(directory_name)
        installed_report = inspect_package(destination, **inspection_options)
        if not installed_report["healthy"]:
            raise PackageLifecycleError(
                "installed package failed post-swap verification: "
                f"{_failure_summary(installed_report)}"
            )
        if not installed_report["installable"]:
            raise PackageLifecycleError(
                "installed package failed post-swap trust-policy verification"
            )
    except Exception:
        if backup is not None and backup.exists():
            for directory_name in reversed(preserved_data):
                current_data = destination / directory_name
                if current_data.exists():
                    current_data.rename(backup / directory_name)
            if destination.exists():
                failed_replacement = destination.parent / (
                    f"{destination.name}.failed-{uuid.uuid4().hex[:8]}"
                )
                destination.rename(failed_replacement)
            backup.rename(destination)
        elif destination.exists() and not source.samefile(destination):
            failed_replacement = destination.parent / (
                f"{destination.name}.failed-{uuid.uuid4().hex[:8]}"
            )
            destination.rename(failed_replacement)
        if stage.exists():
            shutil.rmtree(stage)
        raise

    return {
        "document_type": "twilight-package-install-result",
        "schema_version": "1.0",
        "installed_at": _utc_now(),
        "source": str(source),
        "installation": str(destination),
        "previous_version": existing_version,
        "installed_version": source_version,
        "backup": str(backup) if backup is not None else None,
        "preserved_user_data": preserved_data,
        "healthy": True,
        "trust": installed_report["trust"],
        "release_ready": installed_report["release_ready"],
        "network_access": False,
        "privilege_escalation": False,
        "installed_application_launched": False,
        "analysis_targets_executed": False,
        "rollback_available": backup is not None,
        "boundary": (
            "Installation copied only manifest-declared files, preserved reserved user-data "
            "directories, and did not download or execute analyzed targets. A retained previous "
            "package is a rollback copy, not an authenticity guarantee."
        ),
    }


def compare_versions(left: str, right: str) -> int:
    left_key = _version_key(left)
    right_key = _version_key(right)
    return (left_key > right_key) - (left_key < right_key)


def discover_package_root(start: str | Path | None = None) -> Path | None:
    candidates: list[Path] = []
    if start is not None:
        candidates.append(Path(start))
    executable = getattr(__import__("sys"), "executable", "")
    if executable:
        candidates.append(Path(executable).parent)
    candidates.append(Path.cwd())
    candidates.append(Path(__file__).parent)

    seen: set[str] = set()
    for candidate in candidates:
        current = candidate.expanduser().resolve()
        if current.is_file():
            current = current.parent
        for parent in (current, *current.parents):
            key = os.path.normcase(str(parent))
            if key in seen:
                continue
            seen.add(key)
            if (parent / PACKAGE_MANIFEST_NAME).is_file():
                return parent
    return None


def _read_manifest(path: Path) -> dict:
    if not path.is_file() or path.is_symlink():
        raise PackageLifecycleError(f"package manifest is missing: {path}")
    size = path.stat().st_size
    if size <= 0 or size > MAX_MANIFEST_BYTES:
        raise PackageLifecycleError("package manifest must be between 1 byte and 4 MiB")
    try:
        value = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise PackageLifecycleError(f"package manifest is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise PackageLifecycleError("package manifest root must be an object")
    return value


def _validate_manifest(manifest: dict) -> list[dict]:
    schema_version = manifest.get("schema_version")
    if schema_version not in SUPPORTED_PACKAGE_MANIFEST_SCHEMAS:
        raise PackageLifecycleError(
            f"unsupported package manifest schema: {schema_version!r}"
        )
    document_type = manifest.get("document_type")
    if document_type not in (None, "twilight-package-manifest"):
        raise PackageLifecycleError("package manifest document_type is not recognized")
    package_id = manifest.get("package_id") or manifest.get("package")
    if not isinstance(package_id, str) or not package_id.strip():
        raise PackageLifecycleError("package manifest requires a package identifier")
    version = manifest.get("twilight_version")
    if not isinstance(version, str):
        raise PackageLifecycleError("package manifest requires twilight_version")
    _version_key(version)
    if manifest.get("architecture") != "windows-x64":
        raise PackageLifecycleError("only the windows-x64 package architecture is supported")
    commit = manifest.get("source_commit")
    if commit is not None and (
        not isinstance(commit, str)
        or not re.fullmatch(r"[0-9a-fA-F]{40}", commit)
    ):
        raise PackageLifecycleError("source_commit must be null or a 40-character Git SHA")
    provenance = manifest.get("build_provenance")
    if provenance is not None:
        if not isinstance(provenance, dict):
            raise PackageLifecycleError("build_provenance must be an object")
        for field in ("source_build_lock_digest", "dependency_digest"):
            digest = provenance.get(field)
            if (
                not isinstance(digest, str)
                or not _SHA256_RE.fullmatch(digest.casefold())
            ):
                raise PackageLifecycleError(
                    f"build_provenance {field} must be a lowercase SHA-256 digest"
                )
        if provenance.get("dependency_profile") != "windows-build":
            raise PackageLifecycleError(
                "build_provenance dependency_profile must be windows-build"
            )
        if (
            provenance.get("source_archive_reproducibility")
            != "deterministic-source-only"
        ):
            raise PackageLifecycleError(
                "build_provenance source reproducibility boundary is invalid"
            )
        if provenance.get("binary_reproducibility_proven") is not False:
            raise PackageLifecycleError(
                "build_provenance must not claim binary reproducibility"
            )
        if provenance.get("artifact_hashes_locked") is not False:
            raise PackageLifecycleError(
                "build_provenance must not claim dependency artifact hashes"
            )
    trust_descriptor = manifest.get("trust_policy")
    if schema_version in {"1.1", "1.2"}:
        if not isinstance(trust_descriptor, dict):
            raise PackageLifecycleError(
                f"package manifest schema {schema_version} requires a trust_policy descriptor"
            )
        if trust_descriptor.get("path") != PACKAGE_TRUST_POLICY_NAME:
            raise PackageLifecycleError(
                f"trust_policy path must be {PACKAGE_TRUST_POLICY_NAME}"
            )
        if trust_descriptor.get("profile") not in {
            DEVELOPMENT_UNSIGNED_PROFILE,
            AUTHENTICODE_RELEASE_PROFILE,
        }:
            raise PackageLifecycleError("trust_policy profile is not recognized")
        trust_digest = trust_descriptor.get("sha256")
        if (
            not isinstance(trust_digest, str)
            or not _SHA256_RE.fullmatch(trust_digest)
        ):
            raise PackageLifecycleError(
                "trust_policy sha256 must be a lowercase SHA-256 digest"
            )
    identity_descriptor = manifest.get("application_identity")
    if schema_version == "1.2":
        if not isinstance(identity_descriptor, dict):
            raise PackageLifecycleError(
                "package manifest schema 1.2 requires an application_identity descriptor"
            )
        if identity_descriptor.get("path") != APPLICATION_ICON_METADATA.as_posix():
            raise PackageLifecycleError(
                "application_identity metadata path is not recognized"
            )
        for field in (
            "sha256",
            "master_sha256",
            "windows_sha256",
        ):
            digest = identity_descriptor.get(field)
            if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
                raise PackageLifecycleError(
                    f"application_identity {field} must be a lowercase SHA-256"
                )
    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        raise PackageLifecycleError("package manifest requires a non-empty files array")
    if len(files) > MAX_PACKAGE_FILES:
        raise PackageLifecycleError("package manifest exceeds the 50,000 file limit")

    rows: list[dict] = []
    seen: set[str] = set()
    total = 0
    for index, value in enumerate(files):
        if not isinstance(value, dict):
            raise PackageLifecycleError(f"manifest files[{index}] must be an object")
        relative = _normalize_relative_path(value.get("path"), context="manifest")
        key = relative.casefold()
        if key in seen:
            raise PackageLifecycleError(
                f"duplicate case-insensitive manifest path: {relative}"
            )
        seen.add(key)
        if relative.casefold() == PACKAGE_MANIFEST_NAME.casefold():
            raise PackageLifecycleError("the package manifest must not list itself")
        if relative.split("/", 1)[0].casefold() in USER_DATA_DIRECTORIES:
            raise PackageLifecycleError(
                f"package files must not occupy reserved user-data path: {relative}"
            )
        size = value.get("bytes")
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise PackageLifecycleError(
                f"manifest file size must be a non-negative integer: {relative}"
            )
        total += size
        if total > MAX_EXPANDED_BYTES:
            raise PackageLifecycleError("manifest expanded size exceeds the 8 GiB limit")
        digest = value.get("sha256")
        if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest.casefold()):
            raise PackageLifecycleError(f"invalid SHA-256 in manifest: {relative}")
        rows.append(
            {
                "path": relative,
                "bytes": size,
                "sha256": digest.casefold(),
            }
        )
    row_by_path = {
        row["path"].casefold(): row
        for row in rows
    }
    if schema_version in {"1.1", "1.2"}:
        trust_row = row_by_path.get(
            str(trust_descriptor["path"]).casefold()
        )
        if (
            trust_row is None
            or trust_row["sha256"] != trust_descriptor["sha256"]
        ):
            raise PackageLifecycleError(
                "trust_policy descriptor does not match its Manifest row"
            )
    if schema_version == "1.2":
        expected_identity_rows = {
            APPLICATION_ICON_METADATA.as_posix(): identity_descriptor["sha256"],
            "assets/twilight-icon.png": identity_descriptor["master_sha256"],
            "assets/twilight.ico": identity_descriptor["windows_sha256"],
        }
        for relative, digest in expected_identity_rows.items():
            row = row_by_path.get(relative.casefold())
            if row is None or row["sha256"] != digest:
                raise PackageLifecycleError(
                    f"application_identity descriptor does not match Manifest row: {relative}"
                )
    return rows


def _assess_application_identity(
    root: Path,
    *,
    manifest: dict,
    states: list[dict],
) -> dict[str, object]:
    if manifest.get("schema_version") != "1.2":
        return {
            "required": False,
            "valid": False,
            "status": "legacy-unmeasured",
            "metadata_path": None,
            "metadata_sha256": None,
            "master_sha256": None,
            "windows_sha256": None,
            "message": (
                "Package Manifest schema predates measured application identity."
            ),
        }
    descriptor = manifest["application_identity"]
    required_paths = {
        str(descriptor["path"]).casefold(),
        "assets/twilight-icon.png",
        "assets/twilight.ico",
    }
    state_by_path = {
        str(row["path"]).casefold(): row
        for row in states
    }
    if any(
        state_by_path.get(relative, {}).get("status") != "verified"
        for relative in required_paths
    ):
        return {
            "required": True,
            "valid": False,
            "status": "inventory-invalid",
            "metadata_path": descriptor["path"],
            "metadata_sha256": descriptor["sha256"],
            "master_sha256": descriptor["master_sha256"],
            "windows_sha256": descriptor["windows_sha256"],
            "message": (
                "Application identity files must pass Manifest inventory before "
                "their bounded PNG and ICO structure is inspected."
            ),
        }
    try:
        identity = load_application_identity(root)
    except (ApplicationIdentityError, OSError) as exc:
        return {
            "required": True,
            "valid": False,
            "status": "identity-invalid",
            "metadata_path": descriptor["path"],
            "metadata_sha256": descriptor["sha256"],
            "master_sha256": descriptor["master_sha256"],
            "windows_sha256": descriptor["windows_sha256"],
            "message": str(exc),
        }
    if (
        identity["master"]["sha256"] != descriptor["master_sha256"]
        or identity["windows"]["sha256"] != descriptor["windows_sha256"]
    ):
        return {
            "required": True,
            "valid": False,
            "status": "descriptor-mismatch",
            "metadata_path": descriptor["path"],
            "metadata_sha256": descriptor["sha256"],
            "master_sha256": descriptor["master_sha256"],
            "windows_sha256": descriptor["windows_sha256"],
            "message": (
                "Application identity metadata does not match its Manifest descriptor."
            ),
        }
    return {
        "required": True,
        "valid": True,
        "status": "verified",
        "metadata_path": descriptor["path"],
        "metadata_sha256": descriptor["sha256"],
        "master_sha256": descriptor["master_sha256"],
        "windows_sha256": descriptor["windows_sha256"],
        "sizes": identity["windows"]["sizes"],
        "product": identity["product"],
        "boundary": identity["boundary"],
        "message": (
            "PNG, ICO, product labels, and Manifest hashes match the measured "
            "application identity contract; this is not publisher authentication."
        ),
    }


def _validate_archive(
    package_zip: zipfile.ZipFile,
) -> tuple[list[tuple[zipfile.ZipInfo, str]], str]:
    infos = package_zip.infolist()
    if not infos or len(infos) > MAX_PACKAGE_FILES + 2_000:
        raise PackageLifecycleError("ZIP member count is empty or exceeds the safety limit")
    normalized_names: list[tuple[zipfile.ZipInfo, str]] = []
    seen_raw: set[str] = set()
    total = 0
    manifest_names: list[str] = []
    for info in infos:
        if info.flag_bits & 0x1:
            raise PackageLifecycleError("encrypted ZIP members are not supported")
        name = _normalize_relative_path(info.filename, context="ZIP")
        key = name.casefold()
        if key in seen_raw:
            raise PackageLifecycleError(f"duplicate case-insensitive ZIP path: {name}")
        seen_raw.add(key)
        mode = (info.external_attr >> 16) & 0xFFFF
        file_type = stat.S_IFMT(mode)
        if file_type == stat.S_IFLNK:
            raise PackageLifecycleError(f"symbolic-link ZIP member is blocked: {name}")
        if file_type and file_type not in (stat.S_IFREG, stat.S_IFDIR):
            raise PackageLifecycleError(f"special ZIP member is blocked: {name}")
        if not info.is_dir():
            total += info.file_size
            if total > MAX_EXPANDED_BYTES:
                raise PackageLifecycleError("ZIP expanded size exceeds the 8 GiB limit")
            if info.compress_size == 0 and info.file_size > 0:
                raise PackageLifecycleError(f"invalid compressed size for ZIP member: {name}")
            if (
                info.compress_size > 0
                and info.file_size > 1024 * 1024
                and info.file_size / info.compress_size > MAX_COMPRESSION_RATIO
            ):
                raise PackageLifecycleError(
                    f"ZIP member exceeds the compression-ratio limit: {name}"
                )
        if name.casefold().endswith(f"/{PACKAGE_MANIFEST_NAME.casefold()}") or (
            name.casefold() == PACKAGE_MANIFEST_NAME.casefold()
        ):
            manifest_names.append(name)
        normalized_names.append((info, name))
    if len(manifest_names) != 1:
        raise PackageLifecycleError("ZIP must contain exactly one package manifest")
    manifest_name = manifest_names[0]
    prefix = manifest_name[: -len(PACKAGE_MANIFEST_NAME)].rstrip("/")
    prefix_with_separator = f"{prefix}/" if prefix else ""

    members: list[tuple[zipfile.ZipInfo, str]] = []
    seen_relative: set[str] = set()
    for info, name in normalized_names:
        if prefix:
            if name == prefix and info.is_dir():
                continue
            if not name.startswith(prefix_with_separator):
                raise PackageLifecycleError(
                    f"ZIP member is outside the package root: {name}"
                )
            relative = name[len(prefix_with_separator) :]
        else:
            relative = name
        relative = _normalize_relative_path(relative, context="ZIP")
        key = relative.casefold()
        if key in seen_relative:
            raise PackageLifecycleError(
                f"duplicate case-insensitive package path in ZIP: {relative}"
            )
        seen_relative.add(key)
        members.append((info, relative))
    return members, prefix


def _copy_declared_package(source: Path, destination: Path) -> None:
    if destination.exists():
        raise PackageLifecycleError(f"installation stage already exists: {destination}")
    manifest = _read_manifest(source / PACKAGE_MANIFEST_NAME)
    rows = _validate_manifest(manifest)
    destination.mkdir()
    try:
        for row in rows:
            relative = row["path"]
            source_file = source.joinpath(*PurePosixPath(relative).parts)
            destination_file = destination.joinpath(*PurePosixPath(relative).parts)
            destination_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source_file, destination_file, follow_symlinks=False)
        shutil.copy2(
            source / PACKAGE_MANIFEST_NAME,
            destination / PACKAGE_MANIFEST_NAME,
            follow_symlinks=False,
        )
    except Exception:
        if destination.exists():
            shutil.rmtree(destination)
        raise


def _safe_package_root(value: str | Path, *, must_exist: bool) -> Path:
    path = _absolute_path_without_links(value)
    if must_exist and (not path.is_dir() or path.is_symlink()):
        raise PackageLifecycleError("package root must be an existing regular directory")
    if _is_filesystem_root(path):
        raise PackageLifecycleError("filesystem roots cannot be used as package roots")
    return path


def _safe_new_destination(value: str | Path) -> Path:
    path = _absolute_path_without_links(value)
    if path.exists():
        raise PackageLifecycleError("staging destination must not already exist")
    if _is_filesystem_root(path):
        raise PackageLifecycleError("filesystem roots cannot be staging destinations")
    _ensure_parent_chain_is_not_link(path.parent)
    return path


def _safe_install_root(value: str | Path) -> Path:
    path = _absolute_path_without_links(value)
    if _is_filesystem_root(path):
        raise PackageLifecycleError("filesystem roots cannot be installation directories")
    _ensure_parent_chain_is_not_link(path.parent)
    return path


def _ensure_parent_chain_is_not_link(path: Path) -> None:
    current = path
    while not current.exists() and current != current.parent:
        current = current.parent
    if current.exists() and current.is_symlink():
        raise PackageLifecycleError("destination parent must not be a symbolic link")


def _absolute_path_without_links(value: str | Path) -> Path:
    expanded = Path(value).expanduser()
    absolute = expanded if expanded.is_absolute() else Path.cwd() / expanded
    absolute = Path(os.path.abspath(absolute))
    anchor = Path(absolute.anchor)
    current = anchor
    for part in absolute.parts[1:]:
        current = current / part
        if current.exists() and current.is_symlink():
            raise PackageLifecycleError(
                f"symbolic-link path components are blocked: {current}"
            )
    return absolute


def _normalize_relative_path(value: object, *, context: str) -> str:
    if not isinstance(value, str) or not value:
        raise PackageLifecycleError(f"{context} path must be a non-empty string")
    if "\\" in value:
        raise PackageLifecycleError(f"{context} path must use forward slashes: {value!r}")
    pure = PurePosixPath(value)
    if pure.is_absolute() or value.startswith("/") or not pure.parts:
        raise PackageLifecycleError(f"{context} path must be relative: {value!r}")
    if any(part in ("", ".", "..") for part in pure.parts):
        raise PackageLifecycleError(f"{context} path traversal is blocked: {value!r}")
    for part in pure.parts:
        if ":" in part or part.endswith((" ", ".")):
            raise PackageLifecycleError(f"Windows-unsafe {context} path is blocked: {value!r}")
        stem = part.split(".", 1)[0].casefold()
        if stem in _WINDOWS_RESERVED_NAMES:
            raise PackageLifecycleError(f"Windows reserved {context} path is blocked: {value!r}")
    return pure.as_posix()


def _walk_package_files(root: Path) -> list[tuple[str, Path]]:
    rows: list[tuple[str, Path]] = []
    stack = [root]
    while stack:
        directory = stack.pop()
        try:
            entries = list(os.scandir(directory))
        except OSError:
            relative = directory.relative_to(root).as_posix()
            if relative != ".":
                rows.append((relative, directory))
            continue
        for entry in entries:
            candidate = Path(entry.path)
            relative = candidate.relative_to(root).as_posix()
            try:
                if entry.is_symlink():
                    rows.append((relative, candidate))
                elif entry.is_dir(follow_symlinks=False):
                    if relative.split("/", 1)[0].casefold() not in USER_DATA_DIRECTORIES:
                        stack.append(candidate)
                else:
                    rows.append((relative, candidate))
            except OSError:
                rows.append((relative, candidate))
    return rows


def _copy_bounded(source: BinaryIO, destination: BinaryIO, expected_size: int) -> None:
    copied = 0
    while True:
        block = source.read(1024 * 1024)
        if not block:
            break
        copied += len(block)
        if copied > expected_size or copied > MAX_EXPANDED_BYTES:
            raise PackageLifecycleError("ZIP member expanded beyond its declared size")
        destination.write(block)
    if copied != expected_size:
        raise PackageLifecycleError("ZIP member size did not match its central-directory record")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(1024 * 1024):
            digest.update(block)
    return digest.hexdigest()


def _has_symlink_parent(path: Path, root: Path) -> bool:
    current = path.parent
    while current != root:
        if current.is_symlink():
            return True
        if current == current.parent:
            return True
        current = current.parent
    return False


def _safe_file_size(path: Path) -> int | None:
    try:
        return path.stat(follow_symlinks=False).st_size
    except OSError:
        return None


def _version_key(value: str) -> tuple[int, int, int, int, int]:
    if not isinstance(value, str):
        raise PackageLifecycleError("TWILIGHT version must be a string")
    match = _VERSION_RE.fullmatch(value)
    if match is None:
        raise PackageLifecycleError(f"unsupported TWILIGHT version format: {value!r}")
    stage = match.group("stage")
    stage_rank = {None: 3, "rc": 2, "b": 1, "a": 0}[stage]
    number = int(match.group("number") or 0)
    return (
        int(match.group("major")),
        int(match.group("minor")),
        int(match.group("patch")),
        stage_rank,
        number,
    )


def _paths_overlap(left: Path, right: Path) -> bool:
    try:
        left.relative_to(right)
        return True
    except ValueError:
        pass
    try:
        right.relative_to(left)
        return True
    except ValueError:
        return False


def _is_filesystem_root(path: Path) -> bool:
    return path == path.parent


def _failure_summary(report: dict) -> str:
    counts = report.get("counts", {})
    return ", ".join(
        f"{name}={counts.get(name, 0)}"
        for name in ("modified", "missing", "unexpected", "unreadable")
    )


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()
