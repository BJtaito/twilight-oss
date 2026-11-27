from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from importlib import metadata
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tomllib
from typing import Mapping
import uuid
import zipfile


SOURCE_BUILD_LOCK_NAME = "SOURCE_BUILD_LOCK.json"
SOURCE_ARCHIVE_MANIFEST_NAME = "SOURCE_ARCHIVE_MANIFEST.json"
SOURCE_BUILD_LOCK_DOCUMENT_TYPE = "twilight-source-build-lock"
SOURCE_ARCHIVE_MANIFEST_DOCUMENT_TYPE = "twilight-source-archive-manifest"
SOURCE_BUILD_REPORT_DOCUMENT_TYPE = "twilight-source-build-report"
SOURCE_BUILD_SCHEMA_VERSION = "1.0"
MAX_LOCK_BYTES = 1024 * 1024
MAX_MANIFEST_BYTES = 8 * 1024 * 1024
MAX_SOURCE_FILES = 20_000
MAX_SOURCE_BYTES = 512 * 1024 * 1024
MAX_ARCHIVE_BYTES = 1024 * 1024 * 1024
FIXED_ZIP_TIMESTAMP = (2020, 1, 1, 0, 0, 0)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_EXACT_REQUIREMENT_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9_.-]*)"
    r"==(?P<version>[A-Za-z0-9][A-Za-z0-9_.+!-]*)$"
)
_DECLARED_REQUIREMENT_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9_.-]*)"
    r"(?P<constraints>(?:[<>=!~].*)?)$"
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


class SourceBuildError(ValueError):
    """Raised when source-build evidence cannot be verified safely."""


def source_build_lock_digest(document: Mapping[str, object]) -> str:
    canonical = dict(document)
    canonical.pop("lock_digest", None)
    payload = json.dumps(
        canonical,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def validate_source_build_lock_document(
    document: Mapping[str, object],
) -> dict[str, object]:
    if document.get("document_type") != SOURCE_BUILD_LOCK_DOCUMENT_TYPE:
        raise SourceBuildError("source-build lock document_type is not recognized")
    if document.get("schema_version") != SOURCE_BUILD_SCHEMA_VERSION:
        raise SourceBuildError(
            f"unsupported source-build lock schema: {document.get('schema_version')!r}"
        )
    digest = document.get("lock_digest")
    if not isinstance(digest, str) or not _SHA256_RE.fullmatch(
        digest.casefold()
    ):
        raise SourceBuildError("source-build lock requires a lowercase SHA-256 digest")
    expected_digest = source_build_lock_digest(document)
    if digest != expected_digest:
        raise SourceBuildError("source-build lock digest does not match its content")

    python_version = document.get("python_version")
    if not isinstance(python_version, str) or not re.fullmatch(
        r"\d+\.\d+",
        python_version,
    ):
        raise SourceBuildError("python_version must be a major.minor string")

    archive = document.get("archive")
    if not isinstance(archive, Mapping):
        raise SourceBuildError("source-build lock requires an archive policy")
    if archive.get("format") != "zip-stored":
        raise SourceBuildError("only deterministic zip-stored archives are supported")
    if archive.get("timestamp") != "2020-01-01T00:00:00Z":
        raise SourceBuildError("source archive timestamp policy is not recognized")
    roots = _string_list(archive, "roots", maximum=64, allow_empty=False)
    files = _string_list(archive, "files", maximum=256, allow_empty=False)
    excluded_directories = _string_list(
        archive,
        "excluded_directories",
        maximum=128,
        allow_empty=True,
        simple_names=True,
    )
    excluded_names = _string_list(
        archive,
        "excluded_names",
        maximum=128,
        allow_empty=True,
        simple_names=True,
    )
    excluded_suffixes = _string_list(
        archive,
        "excluded_suffixes",
        maximum=128,
        allow_empty=True,
        suffixes=True,
    )
    for relative in (*roots, *files):
        _normalize_relative_path(relative, context="source lock")
    if len({value.casefold() for value in roots}) != len(roots):
        raise SourceBuildError("source archive roots contain duplicates")
    if len({value.casefold() for value in files}) != len(files):
        raise SourceBuildError("source archive files contain duplicates")

    requirements = document.get("requirements")
    if not isinstance(requirements, Mapping) or not requirements:
        raise SourceBuildError("source-build lock requires dependency profiles")
    if len(requirements) > 16:
        raise SourceBuildError("source-build lock has too many dependency profiles")
    normalized_profiles: dict[str, dict[str, object]] = {}
    for profile_name, raw_profile in requirements.items():
        if (
            not isinstance(profile_name, str)
            or not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", profile_name)
            or not isinstance(raw_profile, Mapping)
        ):
            raise SourceBuildError("dependency profile name or object is invalid")
        requirement_file = raw_profile.get("file")
        if not isinstance(requirement_file, str):
            raise SourceBuildError(
                f"dependency profile {profile_name} requires a file"
            )
        _normalize_relative_path(
            requirement_file,
            context=f"{profile_name} requirement file",
        )
        raw_packages = raw_profile.get("packages")
        if not isinstance(raw_packages, list) or not raw_packages:
            raise SourceBuildError(
                f"dependency profile {profile_name} requires packages"
            )
        if len(raw_packages) > 512:
            raise SourceBuildError(
                f"dependency profile {profile_name} exceeds package limit"
            )
        packages: dict[str, dict[str, str]] = {}
        for index, raw_package in enumerate(raw_packages):
            if not isinstance(raw_package, Mapping):
                raise SourceBuildError(
                    f"{profile_name} packages[{index}] must be an object"
                )
            name = raw_package.get("name")
            version = raw_package.get("version")
            if (
                not isinstance(name, str)
                or not isinstance(version, str)
                or not re.fullmatch(
                    r"[A-Za-z0-9][A-Za-z0-9_.+!-]*",
                    version,
                )
            ):
                raise SourceBuildError(
                    f"{profile_name} packages[{index}] is invalid"
                )
            normalized = _normalize_package_name(name)
            if normalized in packages:
                raise SourceBuildError(
                    f"duplicate package in {profile_name}: {name}"
                )
            packages[normalized] = {"name": name, "version": version}
        normalized_profiles[profile_name] = {
            "file": requirement_file,
            "packages": packages,
        }

    project_contract = document.get("project_contract")
    if not isinstance(project_contract, Mapping):
        raise SourceBuildError("source-build lock requires project_contract")
    if project_contract.get("requires_python") != ">=3.12":
        raise SourceBuildError("source-build Python contract is not recognized")
    for field in (
        "build_system_requires",
        "runtime_dependencies",
        "gui_dependencies",
        "build_dependencies",
    ):
        _string_list(
            project_contract,
            field,
            maximum=64,
            allow_empty=False,
        )

    boundary = document.get("boundary")
    if not isinstance(boundary, Mapping):
        raise SourceBuildError("source-build lock requires a boundary object")
    if boundary.get("artifact_hashes_locked") is not False:
        raise SourceBuildError(
            "source-build lock must not claim dependency artifact hashes"
        )
    if boundary.get("publisher_signatures_verified") is not False:
        raise SourceBuildError(
            "source-build lock must not claim publisher signature verification"
        )
    if boundary.get("exact_versions_locked") is not True:
        raise SourceBuildError(
            "source-build lock must declare exact dependency versions"
        )
    if boundary.get("additional_distributions_rejected") is not False:
        raise SourceBuildError(
            "source-build lock must not claim a hermetic Python environment"
        )
    if boundary.get("source_archive_bytes_deterministic") is not True:
        raise SourceBuildError(
            "source-build lock must declare deterministic source archives"
        )
    if boundary.get("binary_reproducibility_proven") is not False:
        raise SourceBuildError(
            "source-build lock must not claim binary reproducibility"
        )

    return {
        "digest": digest,
        "python_version": python_version,
        "archive": {
            "roots": roots,
            "files": files,
            "excluded_directories": excluded_directories,
            "excluded_names": excluded_names,
            "excluded_suffixes": excluded_suffixes,
        },
        "profiles": normalized_profiles,
        "project_contract": project_contract,
    }


def load_source_build_lock(source_root: str | Path) -> dict[str, object]:
    root = _source_root(source_root)
    path = root / SOURCE_BUILD_LOCK_NAME
    if path.is_symlink():
        raise SourceBuildError("source-build lock must not be a symbolic link")
    try:
        size = path.stat().st_size
        if size > MAX_LOCK_BYTES:
            raise SourceBuildError("source-build lock exceeds the 1 MiB limit")
        raw = path.read_bytes()
    except SourceBuildError:
        raise
    except OSError as exc:
        raise SourceBuildError(f"source-build lock cannot be read: {exc}") from exc
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise SourceBuildError(
            f"source-build lock is not valid UTF-8 JSON: {exc}"
        ) from exc
    if not isinstance(document, dict):
        raise SourceBuildError("source-build lock root must be an object")
    validate_source_build_lock_document(document)
    return document


def inspect_source_build_lock(
    source_root: str | Path,
    *,
    profile: str = "runtime",
    check_installed: bool = False,
) -> dict[str, object]:
    root = _source_root(source_root)
    checks: list[dict[str, object]] = []
    try:
        document = load_source_build_lock(root)
        validated = validate_source_build_lock_document(document)
    except SourceBuildError as exc:
        return _source_build_report(
            operation="lock-check",
            healthy=False,
            source={"root": str(root), "lock": SOURCE_BUILD_LOCK_NAME},
            profile=profile,
            lock_digest="",
            dependency_digest="",
            checks=[
                _check(
                    "lock",
                    SOURCE_BUILD_LOCK_NAME,
                    "invalid",
                    "",
                    "",
                    str(exc),
                )
            ],
        )

    profiles = validated["profiles"]
    if not isinstance(profiles, Mapping) or profile not in profiles:
        available = ", ".join(sorted(str(value) for value in profiles))
        checks.append(
            _check(
                "dependency",
                profile,
                "invalid",
                available,
                profile,
                "requested dependency profile is not declared",
            )
        )
        return _source_build_report(
            operation="lock-check",
            healthy=False,
            source={"root": str(root), "lock": SOURCE_BUILD_LOCK_NAME},
            profile=profile,
            lock_digest=str(validated["digest"]),
            dependency_digest="",
            checks=checks,
        )

    checks.append(
        _check(
            "lock",
            SOURCE_BUILD_LOCK_NAME,
            "verified",
            str(validated["digest"]),
            str(validated["digest"]),
            "canonical lock digest matches",
        )
    )
    profile_document = profiles[profile]
    assert isinstance(profile_document, Mapping)
    locked_packages = profile_document["packages"]
    assert isinstance(locked_packages, Mapping)
    requirement_file = str(profile_document["file"])
    try:
        parsed_packages = _read_requirement_lock(root, requirement_file)
    except SourceBuildError as exc:
        parsed_packages = {}
        checks.append(
            _check(
                "dependency",
                requirement_file,
                "invalid",
                "strict name==version entries",
                "",
                str(exc),
            )
        )
    if parsed_packages:
        expected = {
            str(name): str(value["version"])
            for name, value in locked_packages.items()
            if isinstance(value, Mapping)
        }
        actual = {
            name: value["version"] for name, value in parsed_packages.items()
        }
        checks.append(
            _check(
                "dependency",
                requirement_file,
                "verified" if expected == actual else "changed",
                _dependency_digest(expected),
                _dependency_digest(actual),
                (
                    "exact requirement entries match the source-build lock"
                    if expected == actual
                    else "requirement entries differ from the source-build lock"
                ),
            )
        )

    _check_project_contract(
        root,
        validated,
        locked_packages,
        checks,
        profile=profile,
    )

    if check_installed:
        expected_python = str(validated["python_version"])
        actual_python = f"{sys.version_info.major}.{sys.version_info.minor}"
        checks.append(
            _check(
                "installed",
                "python",
                (
                    "verified"
                    if actual_python == expected_python
                    else "changed"
                ),
                expected_python,
                actual_python,
                (
                    "running Python major.minor matches the source-build lock"
                    if actual_python == expected_python
                    else "running Python major.minor differs from the source-build lock"
                ),
            )
        )
        for normalized_name, value in sorted(locked_packages.items()):
            assert isinstance(value, Mapping)
            expected_version = str(value["version"])
            display_name = str(value["name"])
            try:
                actual_version = metadata.version(display_name)
            except metadata.PackageNotFoundError:
                actual_version = ""
            checks.append(
                _check(
                    "installed",
                    display_name,
                    (
                        "verified"
                        if actual_version == expected_version
                        else "missing"
                        if not actual_version
                        else "changed"
                    ),
                    expected_version,
                    actual_version,
                    (
                        "installed version matches the exact dependency lock"
                        if actual_version == expected_version
                        else "installed version does not match the dependency lock"
                    ),
                )
            )

    expected_versions = {
        str(name): str(value["version"])
        for name, value in locked_packages.items()
        if isinstance(value, Mapping)
    }
    dependency_digest = _dependency_digest(expected_versions)
    healthy = all(item["status"] == "verified" for item in checks)
    return _source_build_report(
        operation="lock-check",
        healthy=healthy,
        source={"root": str(root), "lock": SOURCE_BUILD_LOCK_NAME},
        profile=profile,
        lock_digest=str(validated["digest"]),
        dependency_digest=dependency_digest,
        checks=checks,
    )


def build_source_archive(
    source_root: str | Path,
    destination: str | Path,
) -> dict[str, object]:
    root = _source_root(source_root)
    lock_document = load_source_build_lock(root)
    validated = validate_source_build_lock_document(lock_document)
    profiles = validated["profiles"]
    assert isinstance(profiles, Mapping)
    dependency_profiles: dict[str, str] = {}
    for profile_name in sorted(str(name) for name in profiles):
        lock_report = inspect_source_build_lock(root, profile=profile_name)
        if not lock_report["healthy"]:
            raise SourceBuildError(
                f"source-build dependency profile is not healthy: {profile_name}"
            )
        dependency_profiles[profile_name] = str(
            lock_report["dependency_digest"]
        )
    dependency_lock_digest = _profile_dependency_digest(
        dependency_profiles
    )
    rows, payloads = _collect_source_files(root, validated)
    for profile_name, profile_document in profiles.items():
        assert isinstance(profile_document, Mapping)
        requirement_file = str(profile_document["file"])
        if requirement_file not in payloads:
            raise SourceBuildError(
                "dependency lock is outside the selected source archive: "
                f"{profile_name} ({requirement_file})"
            )
    tree_digest = _source_tree_digest(rows)
    manifest = {
        "document_type": SOURCE_ARCHIVE_MANIFEST_DOCUMENT_TYPE,
        "schema_version": SOURCE_BUILD_SCHEMA_VERSION,
        "archive_format": "zip-stored",
        "fixed_timestamp": "2020-01-01T00:00:00Z",
        "source_lock_digest": validated["digest"],
        "dependency_profiles": dependency_profiles,
        "dependency_lock_digest": dependency_lock_digest,
        "source_tree_sha256": tree_digest,
        "file_count": len(rows),
        "source_bytes": sum(int(row["bytes"]) for row in rows),
        "files": rows,
        "boundary": {
            "source_bytes_exact": True,
            "entry_order_fixed": True,
            "entry_timestamp_fixed": True,
            "entry_permissions_fixed": "0644",
            "compression": "stored",
            "dependency_versions_locked": True,
            "additional_distributions_rejected": False,
            "dependency_artifact_hashes_verified": False,
            "compiler_output_reproducibility_proven": False,
        },
    }
    manifest_bytes = (
        json.dumps(
            manifest,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    ).encode("utf-8")
    if len(manifest_bytes) > MAX_MANIFEST_BYTES:
        raise SourceBuildError("source archive manifest exceeds the 8 MiB limit")

    raw_destination = Path(destination).expanduser()
    if raw_destination.is_symlink():
        raise SourceBuildError("source archive destination must not be a symlink")
    destination_path = raw_destination.resolve()
    if destination_path.suffix.casefold() != ".zip":
        destination_path = destination_path.with_suffix(".zip")
    _validate_archive_destination(root, destination_path, validated)
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination_path.with_name(
        f".{destination_path.name}.tmp-{uuid.uuid4().hex}"
    )
    entries: dict[str, bytes] = {
        SOURCE_ARCHIVE_MANIFEST_NAME: manifest_bytes,
        **payloads,
    }
    try:
        with zipfile.ZipFile(
            temporary,
            "w",
            compression=zipfile.ZIP_STORED,
            allowZip64=True,
        ) as output:
            for relative, payload in sorted(
                entries.items(),
                key=lambda item: item[0],
            ):
                info = zipfile.ZipInfo(relative, FIXED_ZIP_TIMESTAMP)
                info.compress_type = zipfile.ZIP_STORED
                info.create_system = 3
                info.external_attr = (stat.S_IFREG | 0o644) << 16
                info.flag_bits |= 0x800
                output.writestr(info, payload)
        size = temporary.stat().st_size
        if size > MAX_ARCHIVE_BYTES:
            raise SourceBuildError("source archive exceeds the 1 GiB limit")
        archive_sha256 = _sha256_file(temporary)
        os.replace(temporary, destination_path)
    except Exception:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    return _source_build_report(
        operation="archive",
        healthy=True,
        source={
            "root": str(root),
            "lock": SOURCE_BUILD_LOCK_NAME,
            "source_tree_sha256": tree_digest,
        },
        profile="all",
        lock_digest=str(validated["digest"]),
        dependency_digest=dependency_lock_digest,
        checks=[
            _check(
                "archive",
                destination_path.name,
                "verified",
                tree_digest,
                tree_digest,
                "deterministic source archive was created",
            )
        ],
        artifact={
            "path": str(destination_path),
            "size_bytes": destination_path.stat().st_size,
            "sha256": archive_sha256,
            "file_count": len(rows),
            "source_bytes": manifest["source_bytes"],
        },
    )


def verify_source_archive(
    archive: str | Path,
    *,
    source_root: str | Path | None = None,
) -> dict[str, object]:
    raw_path = Path(archive).expanduser()
    checks: list[dict[str, object]] = []
    if raw_path.is_symlink():
        path = raw_path.absolute()
    else:
        path = raw_path.resolve()
    source: dict[str, object] = {"archive": str(path)}
    try:
        if raw_path.is_symlink():
            raise SourceBuildError("source archive must not be a symbolic link")
        archive_size = path.stat().st_size
        if archive_size > MAX_ARCHIVE_BYTES:
            raise SourceBuildError("source archive exceeds the 1 GiB limit")
        archive_sha256 = _sha256_file(path)
        manifest, archived_rows = _inspect_archive_entries(path, checks)
        lock_digest = str(manifest["source_lock_digest"])
        dependency_digest = ""

        embedded_lock = archived_rows.get(SOURCE_BUILD_LOCK_NAME)
        if embedded_lock is None:
            raise SourceBuildError("source archive does not contain its build lock")
        try:
            embedded_document = json.loads(embedded_lock.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise SourceBuildError(
                f"embedded source-build lock is invalid: {exc}"
            ) from exc
        if not isinstance(embedded_document, dict):
            raise SourceBuildError("embedded source-build lock must be an object")
        embedded_validated = validate_source_build_lock_document(
            embedded_document
        )
        if embedded_validated["digest"] != lock_digest:
            raise SourceBuildError(
                "archive manifest and embedded lock digest do not match"
            )
        embedded_profiles = embedded_validated["profiles"]
        assert isinstance(embedded_profiles, Mapping)
        dependency_profiles: dict[str, str] = {}
        for profile_name, profile_document in sorted(
            embedded_profiles.items(),
            key=lambda item: str(item[0]),
        ):
            assert isinstance(profile_document, Mapping)
            requirement_file = str(profile_document["file"])
            requirement_payload = archived_rows.get(requirement_file)
            if requirement_payload is None:
                raise SourceBuildError(
                    "source archive is missing a dependency lock: "
                    f"{profile_name} ({requirement_file})"
                )
            actual_packages = _parse_requirement_lock(
                requirement_payload,
                requirement_file,
            )
            locked_packages = profile_document["packages"]
            assert isinstance(locked_packages, Mapping)
            expected_versions = {
                str(name): str(value["version"])
                for name, value in locked_packages.items()
                if isinstance(value, Mapping)
            }
            actual_versions = {
                name: value["version"]
                for name, value in actual_packages.items()
            }
            if actual_versions != expected_versions:
                raise SourceBuildError(
                    "archived dependency entries differ from the embedded lock: "
                    f"{profile_name}"
                )
            profile_digest = _dependency_digest(expected_versions)
            dependency_profiles[str(profile_name)] = profile_digest
            checks.append(
                _check(
                    "dependency",
                    requirement_file,
                    "verified",
                    profile_digest,
                    profile_digest,
                    (
                        "archived exact dependency entries match the "
                        f"{profile_name} profile"
                    ),
                )
            )
        dependency_digest = _profile_dependency_digest(
            dependency_profiles
        )
        if manifest.get("dependency_profiles") != dependency_profiles:
            raise SourceBuildError(
                "archive manifest dependency profiles do not match embedded locks"
            )
        if manifest.get("dependency_lock_digest") != dependency_digest:
            raise SourceBuildError(
                "archive manifest dependency digest does not match embedded locks"
            )
        checks.append(
            _check(
                "lock",
                SOURCE_BUILD_LOCK_NAME,
                "verified",
                lock_digest,
                lock_digest,
                "embedded lock and archive manifest agree",
            )
        )

        if source_root is not None:
            root = _source_root(source_root)
            source["root"] = str(root)
            current_lock = load_source_build_lock(root)
            current_validated = validate_source_build_lock_document(
                current_lock
            )
            current_rows, _payloads = _collect_source_files(
                root,
                current_validated,
            )
            current_tree = _source_tree_digest(current_rows)
            expected_tree = str(manifest["source_tree_sha256"])
            source["source_tree_sha256"] = current_tree
            checks.append(
                _check(
                    "source",
                    root.name,
                    "verified" if current_tree == expected_tree else "changed",
                    expected_tree,
                    current_tree,
                    (
                        "current source tree matches the archive manifest"
                        if current_tree == expected_tree
                        else "current source tree differs from the archive manifest"
                    ),
                )
            )
            checks.append(
                _check(
                    "lock",
                    SOURCE_BUILD_LOCK_NAME,
                    (
                        "verified"
                        if current_validated["digest"] == lock_digest
                        else "changed"
                    ),
                    lock_digest,
                    str(current_validated["digest"]),
                    "current and embedded source-build lock comparison",
                )
            )

        healthy = all(item["status"] == "verified" for item in checks)
        return _source_build_report(
            operation="verify",
            healthy=healthy,
            source=source,
            profile="all",
            lock_digest=lock_digest,
            dependency_digest=dependency_digest,
            checks=checks,
            artifact={
                "path": str(path),
                "size_bytes": archive_size,
                "sha256": archive_sha256,
                "file_count": manifest["file_count"],
                "source_bytes": manifest["source_bytes"],
            },
        )
    except (OSError, zipfile.BadZipFile, SourceBuildError) as exc:
        checks.append(
            _check(
                "archive",
                path.name,
                "invalid",
                "bounded deterministic source archive",
                "",
                str(exc),
            )
        )
        return _source_build_report(
            operation="verify",
            healthy=False,
            source=source,
            profile="all",
            lock_digest="",
            dependency_digest="",
            checks=checks,
            artifact={
                "path": str(path),
                "size_bytes": _safe_size(path),
                "sha256": "",
            },
        )


def write_source_build_json(
    report: Mapping[str, object],
    destination: str | Path,
) -> Path:
    path = Path(destination).expanduser()
    if path.suffix.casefold() != ".json":
        path = path.with_suffix(".json")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(dict(report), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    os.replace(temporary, path)
    return path.resolve()


def _inspect_archive_entries(
    path: Path,
    checks: list[dict[str, object]],
) -> tuple[dict[str, object], dict[str, bytes]]:
    with zipfile.ZipFile(path, "r") as source:
        infos = source.infolist()
        if not infos or len(infos) > MAX_SOURCE_FILES + 1:
            raise SourceBuildError("source archive member count is invalid")
        seen: set[str] = set()
        payloads: dict[str, bytes] = {}
        total = 0
        previous_path: str | None = None
        for info in infos:
            relative = _normalize_relative_path(
                info.filename,
                context="source archive",
                allow_archive_manifest=True,
            )
            if previous_path is not None and relative <= previous_path:
                raise SourceBuildError(
                    "source archive entry order is not deterministic"
                )
            previous_path = relative
            key = relative.casefold()
            if key in seen:
                raise SourceBuildError(
                    f"duplicate case-insensitive archive path: {relative}"
                )
            seen.add(key)
            if info.is_dir():
                raise SourceBuildError(
                    "deterministic source archive must not contain directory entries"
                )
            if info.flag_bits & 0x1:
                raise SourceBuildError("encrypted source archive entries are blocked")
            if info.compress_type != zipfile.ZIP_STORED:
                raise SourceBuildError(
                    "source archive entry is not stored without compression"
                )
            if info.date_time != FIXED_ZIP_TIMESTAMP:
                raise SourceBuildError(
                    "source archive entry timestamp is not deterministic"
                )
            mode = (info.external_attr >> 16) & 0xFFFF
            if (
                info.create_system != 3
                or stat.S_IFMT(mode) != stat.S_IFREG
                or stat.S_IMODE(mode) != 0o644
            ):
                raise SourceBuildError(
                    "source archive entry mode is not fixed regular-file 0644"
                )
            if (
                info.file_size < 0
                or info.file_size > MAX_SOURCE_BYTES
                or total + info.file_size > MAX_SOURCE_BYTES + MAX_MANIFEST_BYTES
            ):
                raise SourceBuildError("source archive expanded size exceeds limit")
            payload = source.read(info)
            if len(payload) != info.file_size:
                raise SourceBuildError("source archive entry size changed while reading")
            total += len(payload)
            payloads[relative] = payload

    manifest_bytes = payloads.pop(SOURCE_ARCHIVE_MANIFEST_NAME, None)
    if manifest_bytes is None:
        raise SourceBuildError("source archive manifest is missing")
    if len(manifest_bytes) > MAX_MANIFEST_BYTES:
        raise SourceBuildError("source archive manifest exceeds the 8 MiB limit")
    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise SourceBuildError(
            f"source archive manifest is invalid UTF-8 JSON: {exc}"
        ) from exc
    if not isinstance(manifest, dict):
        raise SourceBuildError("source archive manifest root must be an object")
    if manifest.get("document_type") != SOURCE_ARCHIVE_MANIFEST_DOCUMENT_TYPE:
        raise SourceBuildError("source archive manifest type is not recognized")
    if manifest.get("schema_version") != SOURCE_BUILD_SCHEMA_VERSION:
        raise SourceBuildError("source archive manifest schema is unsupported")
    if manifest.get("archive_format") != "zip-stored":
        raise SourceBuildError("source archive manifest format is unsupported")
    if manifest.get("fixed_timestamp") != "2020-01-01T00:00:00Z":
        raise SourceBuildError("source archive manifest timestamp is unsupported")
    lock_digest = manifest.get("source_lock_digest")
    dependency_profiles = manifest.get("dependency_profiles")
    dependency_lock_digest = manifest.get("dependency_lock_digest")
    tree_digest = manifest.get("source_tree_sha256")
    if (
        not isinstance(lock_digest, str)
        or not _SHA256_RE.fullmatch(lock_digest)
        or not isinstance(dependency_profiles, Mapping)
        or not dependency_profiles
        or len(dependency_profiles) > 16
        or any(
            not isinstance(name, str)
            or not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", name)
            or not isinstance(digest, str)
            or not _SHA256_RE.fullmatch(digest)
            for name, digest in dependency_profiles.items()
        )
        or not isinstance(dependency_lock_digest, str)
        or not _SHA256_RE.fullmatch(dependency_lock_digest)
        or not isinstance(tree_digest, str)
        or not _SHA256_RE.fullmatch(tree_digest)
    ):
        raise SourceBuildError("source archive manifest digest is invalid")
    boundary = manifest.get("boundary")
    if not isinstance(boundary, Mapping):
        raise SourceBuildError("source archive manifest boundary is invalid")
    expected_boundary = {
        "source_bytes_exact": True,
        "entry_order_fixed": True,
        "entry_timestamp_fixed": True,
        "entry_permissions_fixed": "0644",
        "compression": "stored",
        "dependency_versions_locked": True,
        "additional_distributions_rejected": False,
        "dependency_artifact_hashes_verified": False,
        "compiler_output_reproducibility_proven": False,
    }
    if dict(boundary) != expected_boundary:
        raise SourceBuildError(
            "source archive manifest boundary claims are not recognized"
        )
    rows = manifest.get("files")
    if (
        not isinstance(rows, list)
        or not rows
        or len(rows) > MAX_SOURCE_FILES
    ):
        raise SourceBuildError("source archive manifest files array is invalid")
    expected: dict[str, dict[str, object]] = {}
    normalized_rows: list[dict[str, object]] = []
    total_bytes = 0
    for index, row in enumerate(rows):
        if not isinstance(row, Mapping):
            raise SourceBuildError(f"manifest files[{index}] must be an object")
        relative = _normalize_relative_path(
            row.get("path"),
            context="source archive manifest",
        )
        key = relative.casefold()
        if key in expected:
            raise SourceBuildError(
                f"duplicate manifest path: {relative}"
            )
        size = row.get("bytes")
        digest = row.get("sha256")
        if (
            isinstance(size, bool)
            or not isinstance(size, int)
            or size < 0
            or not isinstance(digest, str)
            or not _SHA256_RE.fullmatch(digest)
        ):
            raise SourceBuildError(
                f"manifest file size or SHA-256 is invalid: {relative}"
            )
        total_bytes += size
        if total_bytes > MAX_SOURCE_BYTES:
            raise SourceBuildError("manifest source size exceeds limit")
        normalized = {
            "path": relative,
            "bytes": size,
            "sha256": digest,
        }
        expected[key] = normalized
        normalized_rows.append(normalized)
    file_count = manifest.get("file_count")
    source_bytes = manifest.get("source_bytes")
    if (
        isinstance(file_count, bool)
        or not isinstance(file_count, int)
        or file_count != len(normalized_rows)
    ):
        raise SourceBuildError("source archive manifest file_count does not match")
    if (
        isinstance(source_bytes, bool)
        or not isinstance(source_bytes, int)
        or source_bytes != total_bytes
    ):
        raise SourceBuildError("source archive manifest source_bytes does not match")
    if len(payloads) != len(expected):
        raise SourceBuildError("archive members and manifest file count differ")
    for relative, payload in payloads.items():
        row = expected.get(relative.casefold())
        if row is None:
            raise SourceBuildError(
                f"archive member is not declared by the manifest: {relative}"
            )
        if row["path"] != relative:
            raise SourceBuildError(
                f"archive member case differs from the manifest: {relative}"
            )
        digest = hashlib.sha256(payload).hexdigest()
        if len(payload) != row["bytes"] or digest != row["sha256"]:
            raise SourceBuildError(
                f"archive member differs from the manifest: {relative}"
            )
    calculated_tree = _source_tree_digest(normalized_rows)
    if calculated_tree != tree_digest:
        raise SourceBuildError("source tree digest does not match manifest rows")
    checks.append(
        _check(
            "archive",
            path.name,
            "verified",
            tree_digest,
            calculated_tree,
            "all deterministic archive entries match the embedded manifest",
        )
    )
    return manifest, payloads


def _collect_source_files(
    root: Path,
    validated: Mapping[str, object],
) -> tuple[list[dict[str, object]], dict[str, bytes]]:
    archive = validated["archive"]
    assert isinstance(archive, Mapping)
    excluded_directories = {
        str(value).casefold() for value in archive["excluded_directories"]
    }
    excluded_names = {
        str(value).casefold() for value in archive["excluded_names"]
    }
    excluded_suffixes = tuple(
        str(value).casefold() for value in archive["excluded_suffixes"]
    )
    selected: dict[str, Path] = {}

    def add_file(candidate: Path) -> None:
        try:
            relative = candidate.relative_to(root).as_posix()
        except ValueError as exc:
            raise SourceBuildError("source file escaped the source root") from exc
        normalized = _normalize_relative_path(relative, context="source file")
        key = normalized.casefold()
        if key in selected and selected[key] != candidate:
            raise SourceBuildError(
                f"case-insensitive source path collision: {normalized}"
            )
        selected[key] = candidate

    def walk(directory: Path) -> None:
        try:
            entries = sorted(
                os.scandir(directory),
                key=lambda item: item.name.casefold(),
            )
        except OSError as exc:
            raise SourceBuildError(
                f"source directory cannot be read: {directory}: {exc}"
            ) from exc
        for entry in entries:
            name_key = entry.name.casefold()
            if entry.is_symlink():
                raise SourceBuildError(
                    f"symbolic link is blocked from source archive: {entry.path}"
                )
            if entry.is_dir(follow_symlinks=False):
                if name_key not in excluded_directories:
                    walk(Path(entry.path))
                continue
            if not entry.is_file(follow_symlinks=False):
                raise SourceBuildError(
                    f"special source path is blocked: {entry.path}"
                )
            if name_key in excluded_names or name_key.endswith(excluded_suffixes):
                continue
            add_file(Path(entry.path))

    for relative in archive["files"]:
        candidate = root.joinpath(*PurePosixPath(str(relative)).parts)
        if candidate.is_symlink() or not candidate.is_file():
            raise SourceBuildError(
                f"declared source file is missing or linked: {relative}"
            )
        add_file(candidate)
    for relative in archive["roots"]:
        candidate = root.joinpath(*PurePosixPath(str(relative)).parts)
        if candidate.is_symlink() or not candidate.is_dir():
            raise SourceBuildError(
                f"declared source root is missing or linked: {relative}"
            )
        walk(candidate)

    if not selected or len(selected) > MAX_SOURCE_FILES:
        raise SourceBuildError("selected source file count is outside the limit")
    rows: list[dict[str, object]] = []
    payloads: dict[str, bytes] = {}
    total = 0
    for key in sorted(selected):
        candidate = selected[key]
        relative = candidate.relative_to(root).as_posix()
        try:
            payload = candidate.read_bytes()
        except OSError as exc:
            raise SourceBuildError(
                f"source file cannot be read: {relative}: {exc}"
            ) from exc
        total += len(payload)
        if total > MAX_SOURCE_BYTES:
            raise SourceBuildError("selected source exceeds the 512 MiB limit")
        digest = hashlib.sha256(payload).hexdigest()
        rows.append(
            {
                "path": relative,
                "bytes": len(payload),
                "sha256": digest,
            }
        )
        payloads[relative] = payload
    return rows, payloads


def _check_project_contract(
    root: Path,
    validated: Mapping[str, object],
    locked_packages: Mapping[str, object],
    checks: list[dict[str, object]],
    *,
    profile: str,
) -> None:
    path = root / "pyproject.toml"
    if path.is_symlink():
        checks.append(
            _check(
                "project",
                "pyproject.toml",
                "invalid",
                "regular file",
                "symbolic link",
                "project contract file must not be linked",
            )
        )
        return
    try:
        if path.stat().st_size > MAX_LOCK_BYTES:
            raise SourceBuildError("pyproject.toml exceeds the 1 MiB limit")
        document = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError, SourceBuildError) as exc:
        checks.append(
            _check(
                "project",
                "pyproject.toml",
                "invalid",
                "valid bounded TOML",
                "",
                str(exc),
            )
        )
        return
    project = document.get("project")
    build_system = document.get("build-system")
    if not isinstance(project, Mapping) or not isinstance(build_system, Mapping):
        checks.append(
            _check(
                "project",
                "pyproject.toml",
                "invalid",
                "project and build-system tables",
                "",
                "required TOML tables are missing",
            )
        )
        return
    optional = project.get("optional-dependencies")
    optional = optional if isinstance(optional, Mapping) else {}
    contract = validated["project_contract"]
    assert isinstance(contract, Mapping)
    actual = {
        "requires_python": project.get("requires-python"),
        "build_system_requires": build_system.get("requires"),
        "runtime_dependencies": project.get("dependencies"),
        "gui_dependencies": optional.get("gui"),
        "build_dependencies": optional.get("build"),
    }
    for field, actual_value in actual.items():
        expected_value = contract.get(field)
        status = "verified" if actual_value == expected_value else "changed"
        checks.append(
            _check(
                "project",
                f"pyproject.toml:{field}",
                status,
                expected_value,
                actual_value,
                (
                    "project declaration matches the source-build lock"
                    if status == "verified"
                    else "project declaration differs from the source-build lock"
                ),
            )
        )

    fields_by_profile = {
        "runtime": ("runtime_dependencies",),
        "gui": ("runtime_dependencies", "gui_dependencies"),
        "windows-build": (
            "build_system_requires",
            "runtime_dependencies",
            "gui_dependencies",
            "build_dependencies",
        ),
    }
    declarations = []
    for field in fields_by_profile.get(profile, ()):
        value = contract.get(field)
        if isinstance(value, list):
            declarations.extend(str(item) for item in value)
    for declaration in declarations:
        match = _DECLARED_REQUIREMENT_RE.fullmatch(declaration)
        if match is None:
            checks.append(
                _check(
                    "dependency",
                    declaration,
                    "invalid",
                    "bounded PEP 440-style declaration",
                    declaration,
                    "project dependency declaration cannot be compared",
                )
            )
            continue
        normalized = _normalize_package_name(match.group("name"))
        locked = locked_packages.get(normalized)
        if not isinstance(locked, Mapping):
            checks.append(
                _check(
                    "dependency",
                    declaration,
                    "missing",
                    declaration,
                    "",
                    "direct project dependency is absent from this lock profile",
                )
            )
            continue
        locked_version = str(locked["version"])
        satisfies = _version_satisfies(
            locked_version,
            match.group("constraints"),
        )
        checks.append(
            _check(
                "dependency",
                declaration,
                "verified" if satisfies else "changed",
                declaration,
                f"{locked['name']}=={locked_version}",
                (
                    "exact locked version satisfies the project declaration"
                    if satisfies
                    else "exact locked version violates the project declaration"
                ),
            )
        )


def _read_requirement_lock(
    root: Path,
    relative: str,
) -> dict[str, dict[str, str]]:
    path = root.joinpath(*PurePosixPath(relative).parts)
    if path.is_symlink() or not path.is_file():
        raise SourceBuildError(
            f"requirement lock is missing or linked: {relative}"
        )
    try:
        if path.stat().st_size > MAX_LOCK_BYTES:
            raise SourceBuildError(
                f"requirement lock exceeds the 1 MiB limit: {relative}"
            )
        payload = path.read_bytes()
    except SourceBuildError:
        raise
    except OSError as exc:
        raise SourceBuildError(
            f"requirement lock cannot be read: {relative}: {exc}"
        ) from exc
    return _parse_requirement_lock(payload, relative)


def _parse_requirement_lock(
    payload: bytes,
    relative: str,
) -> dict[str, dict[str, str]]:
    if len(payload) > MAX_LOCK_BYTES:
        raise SourceBuildError(
            f"requirement lock exceeds the 1 MiB limit: {relative}"
        )
    try:
        lines = payload.decode("utf-8").splitlines()
    except UnicodeError as exc:
        raise SourceBuildError(
            f"requirement lock is not valid UTF-8: {relative}: {exc}"
        ) from exc
    packages: dict[str, dict[str, str]] = {}
    for number, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = _EXACT_REQUIREMENT_RE.fullmatch(line)
        if match is None:
            raise SourceBuildError(
                f"{relative}:{number} must use exact name==version syntax"
            )
        name = match.group("name")
        normalized = _normalize_package_name(name)
        if normalized in packages:
            raise SourceBuildError(
                f"{relative}:{number} duplicates package {name}"
            )
        packages[normalized] = {
            "name": name,
            "version": match.group("version"),
        }
    if not packages:
        raise SourceBuildError(f"requirement lock is empty: {relative}")
    return packages


def _version_satisfies(version: str, constraints: str) -> bool:
    if not constraints:
        return True
    try:
        version_key = _numeric_version(version)
    except SourceBuildError:
        return False
    for raw in constraints.split(","):
        item = raw.strip()
        match = re.fullmatch(r"(>=|<=|==|!=|>|<)(\d+(?:\.\d+)*)", item)
        if match is None:
            return False
        expected = _numeric_version(match.group(2))
        width = max(len(version_key), len(expected))
        current = version_key + (0,) * (width - len(version_key))
        target = expected + (0,) * (width - len(expected))
        operator = match.group(1)
        if operator == ">=" and not current >= target:
            return False
        if operator == "<=" and not current <= target:
            return False
        if operator == ">" and not current > target:
            return False
        if operator == "<" and not current < target:
            return False
        if operator == "==" and not current == target:
            return False
        if operator == "!=" and not current != target:
            return False
    return True


def _numeric_version(value: str) -> tuple[int, ...]:
    if not re.fullmatch(r"\d+(?:\.\d+)*", value):
        raise SourceBuildError(f"non-numeric dependency version: {value}")
    return tuple(int(part) for part in value.split("."))


def _source_tree_digest(rows: list[dict[str, object]]) -> str:
    digest = hashlib.sha256()
    for row in sorted(rows, key=lambda item: str(item["path"])):
        digest.update(str(row["path"]).encode("utf-8"))
        digest.update(b"\0")
        digest.update(str(row["bytes"]).encode("ascii"))
        digest.update(b"\0")
        digest.update(str(row["sha256"]).encode("ascii"))
        digest.update(b"\n")
    return digest.hexdigest()


def _dependency_digest(packages: Mapping[str, str]) -> str:
    payload = "\n".join(
        f"{name}=={version}"
        for name, version in sorted(packages.items())
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _profile_dependency_digest(profiles: Mapping[str, str]) -> str:
    payload = "\n".join(
        f"{name}:{digest}"
        for name, digest in sorted(profiles.items())
    ).encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def _source_build_report(
    *,
    operation: str,
    healthy: bool,
    source: Mapping[str, object],
    profile: str,
    lock_digest: str,
    dependency_digest: str,
    checks: list[dict[str, object]],
    artifact: Mapping[str, object] | None = None,
) -> dict[str, object]:
    counts = {
        "checks": len(checks),
        "verified": sum(item["status"] == "verified" for item in checks),
        "changed": sum(item["status"] == "changed" for item in checks),
        "missing": sum(item["status"] == "missing" for item in checks),
        "invalid": sum(item["status"] == "invalid" for item in checks),
    }
    return {
        "document_type": SOURCE_BUILD_REPORT_DOCUMENT_TYPE,
        "schema_version": SOURCE_BUILD_SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(
            timespec="seconds"
        ),
        "operation": operation,
        "healthy": bool(healthy),
        "source": dict(source),
        "profile": profile,
        "lock_digest": lock_digest,
        "dependency_digest": dependency_digest,
        "artifact": dict(artifact or {}),
        "counts": counts,
        "checks": checks,
        "boundary": {
            "network_used": False,
            "source_modified": False,
            "archive_extracted": False,
            "dependency_versions_locked": True,
            "additional_distributions_rejected": False,
            "dependency_artifact_hashes_verified": False,
            "compiler_output_reproducibility_proven": False,
            "publisher_identity_verified": False,
        },
        "limitations": [
            "Exact dependency versions are checked, but package artifact hashes and publisher signatures are not locked.",
            "Installed distributions outside the selected dependency profile are not rejected.",
            "Deterministic source ZIP bytes do not prove reproducible native DLL, PyInstaller EXE, or third-party wheel bytes.",
            "A matching source archive hash proves byte equality only when the expected hash came from a trusted channel.",
        ],
    }


def _check(
    category: str,
    path: str,
    status: str,
    expected: object,
    actual: object,
    message: str,
) -> dict[str, object]:
    return {
        "category": category,
        "path": path,
        "status": status,
        "expected": expected,
        "actual": actual,
        "message": message,
    }


def _string_list(
    document: Mapping[str, object],
    field: str,
    *,
    maximum: int,
    allow_empty: bool,
    simple_names: bool = False,
    suffixes: bool = False,
) -> tuple[str, ...]:
    value = document.get(field)
    if not isinstance(value, list) or len(value) > maximum:
        raise SourceBuildError(f"{field} must be a bounded array")
    if not allow_empty and not value:
        raise SourceBuildError(f"{field} must not be empty")
    result = []
    for item in value:
        if not isinstance(item, str) or not item:
            raise SourceBuildError(f"{field} values must be non-empty strings")
        if simple_names and (
            "/" in item or "\\" in item or item in {".", ".."}
        ):
            raise SourceBuildError(f"{field} values must be simple names")
        if suffixes and (
            not item.startswith(".")
            or "/" in item
            or "\\" in item
        ):
            raise SourceBuildError(f"{field} values must be file suffixes")
        result.append(item)
    return tuple(result)


def _normalize_relative_path(
    value: object,
    *,
    context: str,
    allow_archive_manifest: bool = False,
) -> str:
    if (
        not isinstance(value, str)
        or not value
        or "\\" in value
        or "\0" in value
        or value.startswith("/")
        or value.endswith("/")
        or re.match(r"^[A-Za-z]:", value)
    ):
        raise SourceBuildError(f"{context} path is unsafe: {value!r}")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise SourceBuildError(f"{context} path traversal is blocked: {value!r}")
    for part in path.parts:
        if part.endswith((" ", ".")) or ":" in part:
            raise SourceBuildError(f"{context} path is Windows-unsafe: {value!r}")
        stem = part.split(".", 1)[0].casefold()
        if stem in _WINDOWS_RESERVED_NAMES:
            raise SourceBuildError(
                f"{context} path uses a Windows reserved name: {value!r}"
            )
    normalized = path.as_posix()
    if (
        normalized == SOURCE_ARCHIVE_MANIFEST_NAME
        and not allow_archive_manifest
    ):
        raise SourceBuildError(
            f"{context} path collides with the generated archive manifest"
        )
    return normalized


def _normalize_package_name(value: str) -> str:
    return re.sub(r"[-_.]+", "-", value).casefold()


def _source_root(value: str | Path) -> Path:
    path = Path(value).expanduser()
    if path.is_symlink():
        raise SourceBuildError("source root must not be a symbolic link")
    resolved = path.resolve()
    if not resolved.is_dir():
        raise SourceBuildError(f"source root is not a directory: {resolved}")
    return resolved


def _validate_archive_destination(
    root: Path,
    destination: Path,
    validated: Mapping[str, object],
) -> None:
    if destination == root:
        raise SourceBuildError("source archive destination cannot be the source root")
    try:
        relative = destination.relative_to(root).as_posix()
    except ValueError:
        return
    first = relative.split("/", 1)[0].casefold()
    archive = validated["archive"]
    assert isinstance(archive, Mapping)
    selected_roots = {
        str(value).split("/", 1)[0].casefold()
        for value in archive["roots"]
    }
    selected_files = {
        str(value).casefold() for value in archive["files"]
    }
    if first in selected_roots or relative.casefold() in selected_files:
        raise SourceBuildError(
            "source archive destination is inside the selected source tree"
        )


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(1024 * 1024):
            digest.update(block)
    return digest.hexdigest()


def _safe_size(path: Path) -> int | None:
    try:
        return path.stat().st_size
    except OSError:
        return None
