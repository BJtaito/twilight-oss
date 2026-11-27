from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path, PurePosixPath
from twilight.authenticode import (
    AuthenticodeVerificationError,
    TrustAdapter,
    online_authenticode_policy,
    verify_authenticode,
)


PACKAGE_TRUST_POLICY_NAME = "PACKAGE_TRUST_POLICY.json"
PACKAGE_TRUST_POLICY_DOCUMENT_TYPE = "twilight-package-trust-policy"
PACKAGE_TRUST_POLICY_SCHEMA = "1.2"
SUPPORTED_PACKAGE_TRUST_POLICY_SCHEMAS = ("1.0", "1.1", "1.2")
DEVELOPMENT_UNSIGNED_PROFILE = "development-unsigned"
AUTHENTICODE_RELEASE_PROFILE = "authenticode-release"
MAX_PACKAGE_SIGNATURES = 64
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class PackageTrustPolicyError(ValueError):
    """Raised when package trust policy cannot be interpreted safely."""


def build_development_trust_policy(
    *,
    package_id: str,
) -> dict[str, object]:
    policy: dict[str, object] = {
        "document_type": PACKAGE_TRUST_POLICY_DOCUMENT_TYPE,
        "schema_version": PACKAGE_TRUST_POLICY_SCHEMA,
        "policy_id": "twilight-development-unsigned-v1",
        "profile": DEVELOPMENT_UNSIGNED_PROFILE,
        "package_id": package_id,
        "publisher": {
            "identity_pinned": False,
            "subject": None,
            "leaf_certificate_sha256": None,
        },
        "timestamp_authority": {
            "identity_pinned": False,
            "subject": None,
            "leaf_certificate_sha256": None,
        },
        "inventory": {
            "manifest_inventory_sha256": None,
            "external_anchor_required": False,
        },
        "required_signatures": [],
        "release_requirements": {
            "external_policy_digest_required": False,
            "offline_authenticode_required": False,
            "online_revocation_required": False,
            "publisher_certificate_pin_required": False,
            "timestamp_required": False,
            "timestamp_authority_pin_required": False,
            "nested_signature_inventory_required": False,
            "secondary_signatures_allowed": False,
            "fresh_revocation_required": False,
        },
        "boundary": {
            "policy_embedded_in_package": True,
            "policy_self_authenticating": False,
            "manifest_authenticated_by_policy": False,
            "archive_authenticated_by_policy": False,
            "target_execution_required": False,
            "file_safety_claimed": False,
        },
    }
    policy["policy_digest"] = package_trust_policy_digest(policy)
    return policy


def build_release_trust_policy(
    *,
    package_id: str,
    manifest_inventory_sha256: str,
    publisher_subject: str,
    publisher_certificate_sha256: str,
    timestamp_authority_subject: str,
    timestamp_authority_certificate_sha256: str,
    required_paths: list[str] | tuple[str, ...],
    timestamp_required: bool = True,
) -> dict[str, object]:
    policy: dict[str, object] = {
        "document_type": PACKAGE_TRUST_POLICY_DOCUMENT_TYPE,
        "schema_version": PACKAGE_TRUST_POLICY_SCHEMA,
        "policy_id": "twilight-authenticode-release-v3",
        "profile": AUTHENTICODE_RELEASE_PROFILE,
        "package_id": package_id,
        "publisher": {
            "identity_pinned": True,
            "subject": publisher_subject,
            "leaf_certificate_sha256": publisher_certificate_sha256,
        },
        "timestamp_authority": {
            "identity_pinned": True,
            "subject": timestamp_authority_subject,
            "leaf_certificate_sha256": (
                timestamp_authority_certificate_sha256
            ),
        },
        "inventory": {
            "manifest_inventory_sha256": manifest_inventory_sha256,
            "external_anchor_required": True,
        },
        "required_signatures": [
            {
                "path": path,
                "signature_type": "embedded-authenticode",
            }
            for path in required_paths
        ],
        "release_requirements": {
            "external_policy_digest_required": True,
            "offline_authenticode_required": False,
            "online_revocation_required": True,
            "publisher_certificate_pin_required": True,
            "timestamp_required": timestamp_required,
            "timestamp_authority_pin_required": timestamp_required,
            "nested_signature_inventory_required": True,
            "secondary_signatures_allowed": False,
            "fresh_revocation_required": True,
        },
        "boundary": {
            "policy_embedded_in_package": True,
            "policy_self_authenticating": False,
            "manifest_authenticated_by_policy": False,
            "archive_authenticated_by_policy": False,
            "target_execution_required": False,
            "file_safety_claimed": False,
        },
    }
    policy["policy_digest"] = package_trust_policy_digest(policy)
    return validate_package_trust_policy(policy)


def package_trust_policy_digest(policy: dict[str, object]) -> str:
    canonical = dict(policy)
    canonical.pop("policy_digest", None)
    payload = json.dumps(
        canonical,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def package_manifest_inventory_digest(manifest: dict[str, object]) -> str:
    canonical = dict(manifest)
    canonical.pop("trust_policy", None)
    files = canonical.get("files")
    if not isinstance(files, list):
        raise PackageTrustPolicyError(
            "package manifest inventory digest requires a files array"
        )
    canonical["files"] = sorted(
        (
            dict(row)
            for row in files
            if isinstance(row, dict)
            and str(row.get("path", "")).casefold()
            != PACKAGE_TRUST_POLICY_NAME.casefold()
        ),
        key=lambda row: str(row.get("path", "")).casefold(),
    )
    payload = json.dumps(
        canonical,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def validate_package_trust_policy(policy: object) -> dict[str, object]:
    if not isinstance(policy, dict):
        raise PackageTrustPolicyError("package trust policy root must be an object")
    if policy.get("document_type") != PACKAGE_TRUST_POLICY_DOCUMENT_TYPE:
        raise PackageTrustPolicyError("package trust policy document_type is not recognized")
    schema_version = policy.get("schema_version")
    if schema_version not in SUPPORTED_PACKAGE_TRUST_POLICY_SCHEMAS:
        raise PackageTrustPolicyError(
            f"unsupported package trust policy schema: {policy.get('schema_version')!r}"
        )
    for field in ("policy_id", "package_id"):
        value = policy.get(field)
        if not isinstance(value, str) or not value.strip() or len(value) > 256:
            raise PackageTrustPolicyError(
                f"package trust policy {field} must be bounded non-empty text"
            )
    profile = policy.get("profile")
    if profile not in {
        DEVELOPMENT_UNSIGNED_PROFILE,
        AUTHENTICODE_RELEASE_PROFILE,
    }:
        raise PackageTrustPolicyError(
            f"unsupported package trust profile: {profile!r}"
        )
    digest = policy.get("policy_digest")
    expected_digest = package_trust_policy_digest(policy)
    if (
        not isinstance(digest, str)
        or not _SHA256_RE.fullmatch(digest)
        or digest != expected_digest
    ):
        raise PackageTrustPolicyError(
            "package trust policy digest does not match its canonical content"
        )

    publisher = _mapping(policy, "publisher")
    timestamp_authority = (
        _mapping(policy, "timestamp_authority")
        if schema_version in {"1.1", "1.2"}
        else {
            "identity_pinned": False,
            "subject": None,
            "leaf_certificate_sha256": None,
        }
    )
    inventory = _mapping(policy, "inventory")
    subject = publisher.get("subject")
    certificate_digest = publisher.get("leaf_certificate_sha256")
    identity_pinned = publisher.get("identity_pinned")
    if identity_pinned not in (True, False):
        raise PackageTrustPolicyError("publisher identity_pinned must be boolean")
    if subject is not None and (
        not isinstance(subject, str)
        or not subject
        or subject != subject.strip()
        or len(subject) > 2_048
        or any(ord(character) < 0x20 for character in subject)
    ):
        raise PackageTrustPolicyError("publisher subject must be null or bounded text")
    if certificate_digest is not None and (
        not isinstance(certificate_digest, str)
        or not _SHA256_RE.fullmatch(certificate_digest)
    ):
        raise PackageTrustPolicyError(
            "publisher leaf_certificate_sha256 must be null or lowercase SHA-256"
        )
    timestamp_subject = timestamp_authority.get("subject")
    timestamp_certificate_digest = timestamp_authority.get(
        "leaf_certificate_sha256"
    )
    timestamp_identity_pinned = timestamp_authority.get("identity_pinned")
    if timestamp_identity_pinned not in (True, False):
        raise PackageTrustPolicyError(
            "timestamp authority identity_pinned must be boolean"
        )
    if timestamp_subject is not None and (
        not isinstance(timestamp_subject, str)
        or not timestamp_subject
        or timestamp_subject != timestamp_subject.strip()
        or len(timestamp_subject) > 2_048
        or any(ord(character) < 0x20 for character in timestamp_subject)
    ):
        raise PackageTrustPolicyError(
            "timestamp authority subject must be null or bounded text"
        )
    if timestamp_certificate_digest is not None and (
        not isinstance(timestamp_certificate_digest, str)
        or not _SHA256_RE.fullmatch(timestamp_certificate_digest)
    ):
        raise PackageTrustPolicyError(
            "timestamp authority leaf_certificate_sha256 must be null or lowercase SHA-256"
        )
    inventory_digest = inventory.get("manifest_inventory_sha256")
    if inventory_digest is not None and (
        not isinstance(inventory_digest, str)
        or not _SHA256_RE.fullmatch(inventory_digest)
    ):
        raise PackageTrustPolicyError(
            "inventory manifest_inventory_sha256 must be null or lowercase SHA-256"
        )
    if inventory.get("external_anchor_required") not in (True, False):
        raise PackageTrustPolicyError(
            "inventory external_anchor_required must be boolean"
        )

    signatures = policy.get("required_signatures")
    if not isinstance(signatures, list) or len(signatures) > MAX_PACKAGE_SIGNATURES:
        raise PackageTrustPolicyError(
            "required_signatures must be an array of at most 64 entries"
        )
    normalized_signatures: list[dict[str, str]] = []
    seen: set[str] = set()
    for index, row in enumerate(signatures):
        if not isinstance(row, dict):
            raise PackageTrustPolicyError(
                f"required_signatures[{index}] must be an object"
            )
        relative = _relative_package_path(
            row.get("path"),
            context=f"required_signatures[{index}]",
        )
        if PurePosixPath(relative).suffix.casefold() not in {".exe", ".dll"}:
            raise PackageTrustPolicyError(
                f"required_signatures[{index}] must name an EXE or DLL"
            )
        if row.get("signature_type") != "embedded-authenticode":
            raise PackageTrustPolicyError(
                f"required_signatures[{index}] signature_type is unsupported"
            )
        key = relative.casefold()
        if key in seen:
            raise PackageTrustPolicyError(
                f"duplicate case-insensitive signature path: {relative}"
            )
        seen.add(key)
        normalized_signatures.append(
            {
                "path": relative,
                "signature_type": "embedded-authenticode",
            }
        )

    requirements = _mapping(policy, "release_requirements")
    expected_requirements = {
        "external_policy_digest_required",
        "offline_authenticode_required",
        "publisher_certificate_pin_required",
        "timestamp_required",
        "fresh_revocation_required",
    }
    if schema_version in {"1.1", "1.2"}:
        expected_requirements.update(
            {
                "timestamp_authority_pin_required",
                "nested_signature_inventory_required",
                "secondary_signatures_allowed",
            }
        )
    if schema_version == "1.2":
        expected_requirements.add("online_revocation_required")
    for field in expected_requirements:
        if requirements.get(field) not in (True, False):
            raise PackageTrustPolicyError(
                f"release_requirements {field} must be boolean"
            )
    boundary = _mapping(policy, "boundary")
    for field, expected in {
        "policy_embedded_in_package": True,
        "policy_self_authenticating": False,
        "manifest_authenticated_by_policy": False,
        "archive_authenticated_by_policy": False,
        "target_execution_required": False,
        "file_safety_claimed": False,
    }.items():
        if boundary.get(field) is not expected:
            raise PackageTrustPolicyError(
                f"package trust boundary requires {field}={str(expected).lower()}"
            )

    if profile == DEVELOPMENT_UNSIGNED_PROFILE:
        if identity_pinned or subject is not None or certificate_digest is not None:
            raise PackageTrustPolicyError(
                "development-unsigned policy must not claim a publisher identity"
            )
        if (
            timestamp_identity_pinned
            or timestamp_subject is not None
            or timestamp_certificate_digest is not None
        ):
            raise PackageTrustPolicyError(
                "development-unsigned policy must not claim a timestamp authority"
            )
        if normalized_signatures:
            raise PackageTrustPolicyError(
                "development-unsigned policy must not require signatures"
            )
        if any(requirements.values()):
            raise PackageTrustPolicyError(
                "development-unsigned release requirements must all be false"
            )
        if inventory_digest is not None or inventory.get(
            "external_anchor_required"
        ):
            raise PackageTrustPolicyError(
                "development-unsigned policy must not claim anchored inventory"
            )
    else:
        if not identity_pinned or subject is None or certificate_digest is None:
            raise PackageTrustPolicyError(
                "authenticode-release policy requires a pinned publisher subject and certificate SHA-256"
            )
        if not normalized_signatures:
            raise PackageTrustPolicyError(
                "authenticode-release policy requires at least one signed file"
            )
        if schema_version in {"1.1", "1.2"} and (
            not timestamp_identity_pinned
            or timestamp_subject is None
            or timestamp_certificate_digest is None
        ):
            raise PackageTrustPolicyError(
                "authenticode-release policy requires a pinned timestamp authority subject and certificate SHA-256"
            )
        for field in (
            "external_policy_digest_required",
            "publisher_certificate_pin_required",
        ):
            if requirements.get(field) is not True:
                raise PackageTrustPolicyError(
                    f"authenticode-release policy requires {field}=true"
                )
        if schema_version in {"1.0", "1.1"}:
            if requirements.get("offline_authenticode_required") is not True:
                raise PackageTrustPolicyError(
                    "legacy authenticode-release policy requires offline_authenticode_required=true"
                )
            if requirements.get("fresh_revocation_required") is not False:
                raise PackageTrustPolicyError(
                    "fresh revocation is unsupported by the legacy offline release policy"
                )
        else:
            if requirements.get("offline_authenticode_required") is not False:
                raise PackageTrustPolicyError(
                    "current authenticode-release policy requires offline_authenticode_required=false"
                )
            if requirements.get("online_revocation_required") is not True:
                raise PackageTrustPolicyError(
                    "current authenticode-release policy requires online_revocation_required=true"
                )
            if requirements.get("fresh_revocation_required") is not True:
                raise PackageTrustPolicyError(
                    "current authenticode-release policy requires fresh_revocation_required=true"
                )
        if schema_version in {"1.1", "1.2"}:
            if requirements.get("timestamp_required") is not True:
                raise PackageTrustPolicyError(
                    "authenticode-release policy schema 1.1 requires timestamp_required=true"
                )
            for field in (
                "timestamp_authority_pin_required",
                "nested_signature_inventory_required",
            ):
                if requirements.get(field) is not True:
                    raise PackageTrustPolicyError(
                        f"authenticode-release policy requires {field}=true"
                    )
            if requirements.get("secondary_signatures_allowed") is not False:
                raise PackageTrustPolicyError(
                    "authenticode-release policy must reject secondary signatures"
                )
        if (
            inventory_digest is None
            or inventory.get("external_anchor_required") is not True
        ):
            raise PackageTrustPolicyError(
                "authenticode-release policy requires an externally anchored Manifest inventory SHA-256"
            )

    normalized = dict(policy)
    normalized["required_signatures"] = normalized_signatures
    normalized["timestamp_authority"] = timestamp_authority
    normalized_requirements = dict(requirements)
    for field in (
        "timestamp_authority_pin_required",
        "nested_signature_inventory_required",
        "secondary_signatures_allowed",
        "online_revocation_required",
    ):
        normalized_requirements.setdefault(field, False)
    normalized["release_requirements"] = normalized_requirements
    return normalized


def assess_package_trust(
    root: Path,
    *,
    manifest: dict[str, object],
    package_id: str,
    manifest_schema_version: str,
    manifest_rows: list[dict[str, object]],
    descriptor: object,
    inventory_healthy: bool,
    verify_signatures: bool,
    approve_trust_verification: bool,
    approve_revocation_network: bool,
    expected_policy_sha256: str | None,
    authenticode_adapter: TrustAdapter | None,
) -> dict[str, object]:
    if manifest_schema_version == "1.0":
        release_assessment_requested = bool(
            verify_signatures or expected_policy_sha256 is not None
        )
        return _unsigned_assessment(
            profile="legacy-unsigned",
            status=(
                "legacy-policy-downgrade-blocked"
                if release_assessment_requested
                else "legacy-unsigned"
            ),
            inventory_healthy=inventory_healthy,
            installable=(
                inventory_healthy and not release_assessment_requested
            ),
            message=(
                "Legacy schema 1.0 has no package trust policy. Inventory installation "
                "is retained only when Release verification was not requested; it is "
                "never release-ready."
            ),
        )

    if not isinstance(descriptor, dict):
        raise PackageTrustPolicyError(
            "package manifest schema 1.1 requires a trust_policy descriptor"
        )
    if descriptor.get("path") != PACKAGE_TRUST_POLICY_NAME:
        raise PackageTrustPolicyError(
            f"package trust policy path must be {PACKAGE_TRUST_POLICY_NAME}"
        )
    descriptor_digest = descriptor.get("sha256")
    if (
        not isinstance(descriptor_digest, str)
        or not _SHA256_RE.fullmatch(descriptor_digest)
    ):
        raise PackageTrustPolicyError(
            "package trust policy descriptor requires a lowercase SHA-256"
        )
    row_by_path = {
        str(row["path"]).casefold(): row
        for row in manifest_rows
    }
    manifest_row = row_by_path.get(PACKAGE_TRUST_POLICY_NAME.casefold())
    if manifest_row is None or manifest_row.get("sha256") != descriptor_digest:
        raise PackageTrustPolicyError(
            "package trust policy descriptor must match its manifest file row"
        )
    policy_path = root / PACKAGE_TRUST_POLICY_NAME
    try:
        if policy_path.is_symlink() or not policy_path.is_file():
            raise PackageTrustPolicyError(
                "package trust policy must be a regular package file"
            )
        if policy_path.stat().st_size > 256 * 1024:
            raise PackageTrustPolicyError(
                "package trust policy exceeds the 256 KiB limit"
            )
        raw = policy_path.read_bytes()
        actual_digest = hashlib.sha256(raw).hexdigest()
        if actual_digest != descriptor_digest:
            raise PackageTrustPolicyError(
                "package trust policy bytes do not match the manifest descriptor"
            )
        policy = validate_package_trust_policy(
            json.loads(raw.decode("utf-8-sig"))
        )
    except PackageTrustPolicyError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise PackageTrustPolicyError(
            f"package trust policy is not valid bounded UTF-8 JSON: {exc}"
        ) from exc
    if policy["package_id"] != package_id:
        raise PackageTrustPolicyError(
            "package trust policy package_id does not match the manifest"
        )
    if descriptor.get("profile") != policy["profile"]:
        raise PackageTrustPolicyError(
            "package trust policy profile does not match the manifest descriptor"
        )

    profile = str(policy["profile"])
    policy_digest = str(policy["policy_digest"])
    external_digest_valid = (
        expected_policy_sha256 is not None
        and _SHA256_RE.fullmatch(expected_policy_sha256) is not None
    )
    external_policy_match = (
        external_digest_valid and expected_policy_sha256 == policy_digest
    )
    base = {
        "policy": {
            "path": PACKAGE_TRUST_POLICY_NAME,
            "profile": profile,
            "policy_id": policy["policy_id"],
            "policy_digest": policy_digest,
            "file_sha256": actual_digest,
            "external_expected_sha256": expected_policy_sha256,
            "external_digest_match": external_policy_match,
            "self_authenticating": False,
            "schema_version": policy["schema_version"],
        },
        "publisher": policy["publisher"],
        "timestamp_authority": policy["timestamp_authority"],
        "inventory": {
            "expected_manifest_inventory_sha256": policy["inventory"][  # type: ignore[index]
                "manifest_inventory_sha256"
            ],
            "actual_manifest_inventory_sha256": package_manifest_inventory_digest(
                manifest
            ),
            "manifest_inventory_match": False,
            "external_anchor_required": policy["inventory"][  # type: ignore[index]
                "external_anchor_required"
            ],
        },
        "signature_verification": {
            "requested": verify_signatures,
            "fresh_approval_required": profile == AUTHENTICODE_RELEASE_PROFILE,
            "approved_for_this_run": (
                approve_trust_verification if verify_signatures else False
            ),
            "network_approval_required": (
                profile == AUTHENTICODE_RELEASE_PROFILE
                and policy["schema_version"] == "1.2"
            ),
            "network_approved_for_this_run": (
                approve_revocation_network
                if verify_signatures and policy["schema_version"] == "1.2"
                else False
            ),
            "stored_for_replay": False,
            "files": [],
        },
        "release_requirements": policy["release_requirements"],
    }
    base["inventory"]["manifest_inventory_match"] = (  # type: ignore[index]
        base["inventory"]["expected_manifest_inventory_sha256"]  # type: ignore[index]
        is not None
        and base["inventory"]["expected_manifest_inventory_sha256"]  # type: ignore[index]
        == base["inventory"]["actual_manifest_inventory_sha256"]  # type: ignore[index]
    )
    if profile == DEVELOPMENT_UNSIGNED_PROFILE:
        release_assessment_requested = bool(
            verify_signatures or expected_policy_sha256 is not None
        )
        return {
            **base,
            "status": "development-unsigned",
            "inventory_healthy": inventory_healthy,
            "installable": (
                inventory_healthy and not release_assessment_requested
            ),
            "release_ready": False,
            "message": (
                "Development package inventory is installable only without Release "
                "verification; no publisher signature or release authenticity is claimed."
            ),
            "boundary": _assessment_boundary(),
        }

    if verify_signatures and not approve_trust_verification:
        raise PackageTrustPolicyError(
            "release package signature verification requires fresh approval"
        )
    if (
        verify_signatures
        and policy["schema_version"] == "1.2"
        and not approve_revocation_network
    ):
        raise PackageTrustPolicyError(
            "release package current revocation verification requires fresh network approval"
        )
    manifest_rows_by_path = {
        str(row["path"]).casefold(): row
        for row in manifest_rows
    }
    signature_rows: list[dict[str, object]] = []
    all_trusted = bool(verify_signatures)
    all_identity_matched = bool(verify_signatures)
    all_subjects_matched = bool(verify_signatures)
    all_timestamp_matched = bool(verify_signatures)
    all_timestamp_authorities_matched = bool(verify_signatures)
    all_signature_inventories_matched = bool(verify_signatures)
    all_signature_sources_embedded = bool(verify_signatures)
    all_revocation_current = bool(verify_signatures)
    timestamp_required = bool(
        policy["release_requirements"]["timestamp_required"]  # type: ignore[index]
    )
    publisher = policy["publisher"]
    timestamp_authority = policy["timestamp_authority"]
    expected_certificate = str(publisher["leaf_certificate_sha256"])  # type: ignore[index]
    expected_subject = str(publisher["subject"])  # type: ignore[index]
    expected_timestamp_certificate = timestamp_authority.get(  # type: ignore[union-attr]
        "leaf_certificate_sha256"
    )
    expected_timestamp_subject = timestamp_authority.get("subject")  # type: ignore[union-attr]
    current_release_policy = policy["schema_version"] == "1.2"
    complete_signing_policy = policy["schema_version"] in {"1.1", "1.2"}
    for requirement in policy["required_signatures"]:  # type: ignore[assignment]
        relative = str(requirement["path"])
        manifest_file = manifest_rows_by_path.get(relative.casefold())
        if manifest_file is None:
            raise PackageTrustPolicyError(
                f"required signature path is not a manifest file: {relative}"
            )
        row: dict[str, object] = {
            "path": relative,
            "signature_type": "embedded-authenticode",
            "observed_signature_source": None,
            "embedded_signature_requirement_met": False,
            "status": "not-requested",
            "trusted_offline": False,
            "trusted_current": False,
            "revocation_checked": False,
            "network_requested": False,
            "revocation_requirement_met": False,
            "publisher_identity_extracted": False,
            "signer_certificate_sha256": None,
            "signer_subject": None,
            "publisher_certificate_match": False,
            "publisher_subject_match": False,
            "manifest_sha256_match": False,
            "timestamp_present": None,
            "timestamp_requirement_met": not timestamp_required,
            "timestamp_certificate_sha256": None,
            "timestamp_subject": None,
            "timestamp_authority_certificate_match": False,
            "timestamp_authority_subject_match": False,
            "timestamp_authority_requirement_met": False,
            "signature_inventory_supported": False,
            "secondary_signature_count": None,
            "signature_inventory_requirement_met": False,
        }
        if verify_signatures:
            try:
                evidence = verify_authenticode(
                    root.joinpath(*PurePosixPath(relative).parts),
                    approve_trust_verification=True,
                    approve_network_access=(
                        approve_revocation_network
                        if current_release_policy
                        else False
                    ),
                    policy=(
                        online_authenticode_policy()
                        if current_release_policy
                        else None
                    ),
                    adapter=authenticode_adapter,
                )
            except AuthenticodeVerificationError as exc:
                raise PackageTrustPolicyError(
                    f"signature verification failed for {relative}: {exc}"
                ) from exc
            verdict = evidence["verdict"]
            signature = evidence.get("signature")
            signature = signature if isinstance(signature, dict) else {}
            signature_source = signature.get("source")
            embedded_source_match = signature_source == "embedded"
            signer = evidence.get("signer")
            signer = signer if isinstance(signer, dict) else {}
            certificate = signer.get("leaf_certificate_sha256")
            signer_subject = signer.get("subject")
            timestamp_present = signer.get("timestamp_present")
            timestamp_certificate = signer.get(
                "timestamp_leaf_certificate_sha256"
            )
            timestamp_subject = signer.get("timestamp_subject")
            inventory = evidence.get("signature_inventory")
            inventory = inventory if isinstance(inventory, dict) else {}
            manifest_digest_match = (
                evidence["target"]["sha256"] == manifest_file["sha256"]
            )
            trusted = verdict.get("trusted") is True
            trusted_current = (
                trusted
                and verdict.get("status") == "trusted-current"
                and verdict.get("revocation_checked") is True
                and evidence.get("boundary", {}).get("network_requested") is True
            )
            revocation_match = (
                trusted_current if current_release_policy else trusted
            )
            identity_extracted = (
                verdict.get("publisher_identity_extracted") is True
            )
            identity_match = (
                identity_extracted
                and isinstance(certificate, str)
                and certificate == expected_certificate
            )
            subject_match = (
                identity_extracted
                and isinstance(signer_subject, str)
                and signer_subject == expected_subject
            )
            timestamp_match = (
                timestamp_present is True if timestamp_required else True
            )
            timestamp_certificate_match = (
                complete_signing_policy
                and isinstance(timestamp_certificate, str)
                and timestamp_certificate == expected_timestamp_certificate
            )
            timestamp_subject_match = (
                complete_signing_policy
                and isinstance(timestamp_subject, str)
                and timestamp_subject == expected_timestamp_subject
            )
            timestamp_authority_match = (
                timestamp_match
                and timestamp_certificate_match
                and timestamp_subject_match
                and signer.get("timestamp_signer_count") == 1
            )
            signature_inventory_match = (
                complete_signing_policy
                and inventory.get("supported") is True
                and inventory.get("all_indices_verified") is True
                and inventory.get("primary_count") == 1
                and inventory.get("secondary_count") == 0
                and inventory.get("total_count") == 1
            )
            row.update(
                {
                    "status": verdict.get("status"),
                    "observed_signature_source": signature_source,
                    "embedded_signature_requirement_met": embedded_source_match,
                    "trusted_offline": (
                        trusted and not current_release_policy
                    ),
                    "trusted_current": trusted_current,
                    "revocation_checked": verdict.get("revocation_checked") is True,
                    "network_requested": evidence.get("boundary", {}).get(
                        "network_requested"
                    ) is True,
                    "revocation_requirement_met": revocation_match,
                    "publisher_identity_extracted": identity_extracted,
                    "signer_certificate_sha256": certificate,
                    "signer_subject": signer_subject,
                    "publisher_certificate_match": identity_match,
                    "publisher_subject_match": subject_match,
                    "manifest_sha256_match": manifest_digest_match,
                    "timestamp_present": timestamp_present,
                    "timestamp_requirement_met": timestamp_match,
                    "timestamp_certificate_sha256": timestamp_certificate,
                    "timestamp_subject": timestamp_subject,
                    "timestamp_authority_certificate_match": (
                        timestamp_certificate_match
                    ),
                    "timestamp_authority_subject_match": (
                        timestamp_subject_match
                    ),
                    "timestamp_authority_requirement_met": (
                        timestamp_authority_match
                    ),
                    "signature_inventory_supported": (
                        inventory.get("supported") is True
                    ),
                    "secondary_signature_count": inventory.get(
                        "secondary_count"
                    ),
                    "signature_inventory_requirement_met": (
                        signature_inventory_match
                    ),
                    "authenticode_policy_digest": evidence["policy"][
                        "policy_digest"
                    ],
                }
            )
            all_trusted = all_trusted and trusted and manifest_digest_match
            all_identity_matched = all_identity_matched and identity_match
            all_subjects_matched = all_subjects_matched and subject_match
            all_timestamp_matched = all_timestamp_matched and timestamp_match
            all_timestamp_authorities_matched = (
                all_timestamp_authorities_matched
                and timestamp_authority_match
            )
            all_signature_inventories_matched = (
                all_signature_inventories_matched
                and signature_inventory_match
            )
            all_signature_sources_embedded = (
                all_signature_sources_embedded and embedded_source_match
            )
            all_revocation_current = (
                all_revocation_current and revocation_match
            )
        else:
            all_trusted = False
            all_identity_matched = False
            all_subjects_matched = False
            if timestamp_required:
                all_timestamp_matched = False
            all_timestamp_authorities_matched = False
            all_signature_inventories_matched = False
            all_signature_sources_embedded = False
            all_revocation_current = False
        signature_rows.append(row)
    base["signature_verification"]["files"] = signature_rows  # type: ignore[index]

    release_ready = bool(
        inventory_healthy
        and base["inventory"]["manifest_inventory_match"]  # type: ignore[index]
        and external_policy_match
        and all_trusted
        and all_identity_matched
        and all_subjects_matched
        and all_timestamp_matched
        and all_timestamp_authorities_matched
        and all_signature_inventories_matched
        and all_signature_sources_embedded
        and all_revocation_current
    )
    if release_ready:
        status = "release-ready"
        message = (
            "The package satisfies the pinned Authenticode release policy with "
            "current-revocation evaluation at this verification time."
        )
    elif not current_release_policy:
        status = "release-policy-upgrade-required"
        message = (
            "Release policy schema 1.0 does not pin the timestamp authority "
            "or reject ambiguous secondary signatures."
        )
    elif (
        base["inventory"]["manifest_inventory_match"]  # type: ignore[index]
        is not True
    ):
        status = "manifest-inventory-anchor-mismatch"
        message = (
            "Release policy does not match the complete Manifest inventory digest."
        )
    elif not verify_signatures:
        status = "verification-required"
        message = "Release policy requires explicit signature and current-revocation verification."
    elif not external_policy_match:
        status = "policy-anchor-required"
        message = (
            "Release policy requires an independently obtained matching policy digest."
        )
    elif not all_identity_matched or not all_subjects_matched:
        status = "publisher-identity-unverified"
        message = (
            "Offline trust did not extract and match the pinned publisher certificate."
        )
    elif not all_signature_sources_embedded:
        status = "embedded-signature-required"
        message = (
            "Release files require embedded Authenticode; a local catalog trust "
            "decision is evidence but does not satisfy the package release policy."
        )
    elif not all_timestamp_authorities_matched:
        status = "timestamp-authority-unverified"
        message = (
            "Offline trust did not extract exactly one timestamp authority "
            "matching the pinned certificate and subject."
        )
    elif not all_signature_inventories_matched:
        status = "unexpected-secondary-signatures"
        message = (
            "Release files must expose a complete one-signature inventory with "
            "no secondary Authenticode signatures."
        )
    elif not all_revocation_current:
        status = "current-revocation-required"
        message = (
            "Release files require a separately approved current-revocation "
            "evaluation for the complete Authenticode chain."
        )
    else:
        status = "release-policy-failed"
        message = "One or more release signing requirements were not satisfied."
    return {
        **base,
        "status": status,
        "inventory_healthy": inventory_healthy,
        "installable": release_ready,
        "release_ready": release_ready,
        "message": message,
        "boundary": _assessment_boundary(),
    }


def _unsigned_assessment(
    *,
    profile: str,
    status: str,
    inventory_healthy: bool,
    installable: bool,
    message: str,
) -> dict[str, object]:
    return {
        "status": status,
        "inventory_healthy": inventory_healthy,
        "installable": installable,
        "release_ready": False,
        "message": message,
        "policy": {
            "path": None,
            "profile": profile,
            "policy_id": None,
            "policy_digest": None,
            "file_sha256": None,
            "external_expected_sha256": None,
            "external_digest_match": False,
            "self_authenticating": False,
        },
        "publisher": {
            "identity_pinned": False,
            "subject": None,
            "leaf_certificate_sha256": None,
        },
        "timestamp_authority": {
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
            "requested": False,
            "fresh_approval_required": False,
            "approved_for_this_run": False,
            "network_approval_required": False,
            "network_approved_for_this_run": False,
            "stored_for_replay": False,
            "files": [],
        },
        "release_requirements": {
            "external_policy_digest_required": False,
            "offline_authenticode_required": False,
            "online_revocation_required": False,
            "publisher_certificate_pin_required": False,
            "timestamp_required": False,
            "timestamp_authority_pin_required": False,
            "nested_signature_inventory_required": False,
            "secondary_signatures_allowed": False,
            "fresh_revocation_required": False,
        },
        "boundary": _assessment_boundary(),
    }


def _assessment_boundary() -> dict[str, bool]:
    return {
        "inventory_hashes_are_publisher_authentication": False,
        "embedded_policy_is_trusted_without_external_anchor": False,
        "offline_trust_proves_not_revoked": False,
        "direct_revocation_server_contact_proven": False,
        "archive_transport_authenticated": False,
        "file_safety_claimed": False,
        "package_files_executed": False,
    }


def _mapping(policy: dict[str, object], field: str) -> dict[str, object]:
    value = policy.get(field)
    if not isinstance(value, dict):
        raise PackageTrustPolicyError(f"package trust policy {field} must be an object")
    return value


def _relative_package_path(value: object, *, context: str) -> str:
    if not isinstance(value, str) or not value or "\\" in value:
        raise PackageTrustPolicyError(
            f"{context} path must be a non-empty forward-slash path"
        )
    pure = PurePosixPath(value)
    if pure.is_absolute() or any(part in ("", ".", "..") for part in pure.parts):
        raise PackageTrustPolicyError(f"{context} path must be package-relative")
    if any(":" in part or part.endswith((" ", ".")) for part in pure.parts):
        raise PackageTrustPolicyError(f"{context} path is not Windows-safe")
    return pure.as_posix()
