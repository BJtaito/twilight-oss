from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from typing import Callable
import uuid


AUTHENTICODE_DOCUMENT_TYPE = "twilight-authenticode-verification"
AUTHENTICODE_SCHEMA_VERSION = "1.6"
AUTHENTICODE_POLICY_ID = "windows-offline-authenticode-v1"
AUTHENTICODE_ONLINE_POLICY_ID = "windows-online-revocation-authenticode-v1"
MAX_AUTHENTICODE_BYTES = 512 * 1024 * 1024
MAX_AUTHENTICODE_REPORT_BYTES = 4 * 1024 * 1024
MAX_SIGNER_CERTIFICATE_BYTES = 1024 * 1024
MAX_SIGNER_SUBJECT_CHARS = 2_048
MAX_PROVIDER_CERTIFICATES = 32
MAX_TIMESTAMP_SIGNERS = 16
MAX_SECONDARY_SIGNATURES = 16
MAX_CATALOG_CANDIDATES = 16
SUPPORTED_SIGNATURE_SOURCES = frozenset({"embedded", "catalog", "none", "unknown"})
_CHUNK_BYTES = 1024 * 1024

# WinVerifyTrust return values are LONG/HRESULT values. Keep them unsigned in
# evidence so the value is stable across Python and Windows architectures.
TRUST_E_PROVIDER_UNKNOWN = 0x800B0001
TRUST_E_SUBJECT_FORM_UNKNOWN = 0x800B0003
TRUST_E_SUBJECT_NOT_TRUSTED = 0x800B0004
TRUST_E_NOSIGNATURE = 0x800B0100
CERT_E_EXPIRED = 0x800B0101
CERT_E_UNTRUSTEDROOT = 0x800B0109
CERT_E_CHAINING = 0x800B010A
CERT_E_REVOKED = 0x800B010C
CERT_E_WRONG_USAGE = 0x800B0110
TRUST_E_EXPLICIT_DISTRUST = 0x800B0111
CRYPT_E_NO_REVOCATION_CHECK = 0x80092012
CRYPT_E_REVOCATION_OFFLINE = 0x80092013
CRYPT_E_SECURITY_SETTINGS = 0x80092026
TRUST_E_BAD_DIGEST = 0x80096010

_STATUS_MESSAGES = {
    0: "WinVerifyTrust accepted the embedded Authenticode signature under the offline policy.",
    TRUST_E_NOSIGNATURE: "Windows did not find an embedded Authenticode signature.",
    TRUST_E_SUBJECT_FORM_UNKNOWN: "Windows did not recognize a supported signature subject.",
    TRUST_E_PROVIDER_UNKNOWN: "Windows did not find a trust provider for this subject.",
    TRUST_E_BAD_DIGEST: "The embedded signature digest does not match the file content.",
    CERT_E_EXPIRED: "The signing certificate is not valid at the verification time.",
    CERT_E_UNTRUSTEDROOT: "The certificate chain does not terminate in a trusted Windows root.",
    CERT_E_CHAINING: "Windows could not build a certificate chain.",
    CERT_E_REVOKED: "Windows reported a revoked certificate from locally available state.",
    CERT_E_WRONG_USAGE: "The certificate is not valid for the requested signing usage.",
    TRUST_E_EXPLICIT_DISTRUST: "Windows explicitly distrusts the signer or chain.",
    TRUST_E_SUBJECT_NOT_TRUSTED: "Windows did not trust the signed subject.",
    CRYPT_E_NO_REVOCATION_CHECK: "Windows could not perform a revocation check for the certificate.",
    CRYPT_E_REVOCATION_OFFLINE: "Revocation state was unavailable offline.",
    CRYPT_E_SECURITY_SETTINGS: "Local Windows security policy rejected the signature.",
}


def _wintrust_status_message(status: int, *, check_revocation: bool) -> str:
    if status == 0 and check_revocation:
        return (
            "WinVerifyTrust accepted the Authenticode signature while whole-chain "
            "revocation retrieval excluding the root was allowed."
        )
    return _STATUS_MESSAGES.get(
        status,
        f"WinVerifyTrust returned unclassified status 0x{status:08x}.",
    )


class AuthenticodeVerificationError(ValueError):
    """Raised when offline Authenticode verification cannot start safely."""


@dataclass(frozen=True, slots=True)
class WinTrustSignatureObservation:
    index: int
    status_code: int
    signer_certificate_sha256: str
    signer_certificate_bytes: int
    signer_subject: str
    timestamp_certificate_sha256: str | None = None
    timestamp_certificate_bytes: int | None = None
    timestamp_subject: str | None = None
    timestamp_signer_count: int = 0


@dataclass(frozen=True, slots=True)
class WinTrustCatalogObservation:
    index: int
    status_code: int
    signer_certificate_sha256: str | None = None
    signer_certificate_bytes: int | None = None
    signer_subject: str | None = None


@dataclass(frozen=True, slots=True)
class WinTrustObservation:
    available: bool
    status_code: int | None
    message: str
    adapter: str = "windows-winverifytrust"
    signer_certificate_sha256: str | None = None
    signer_certificate_bytes: int | None = None
    signer_subject: str | None = None
    timestamp_present: bool | None = None
    timestamp_signer_count: int | None = None
    timestamp_certificate_sha256: str | None = None
    timestamp_certificate_bytes: int | None = None
    timestamp_subject: str | None = None
    secondary_signature_count: int | None = None
    signatures: tuple[WinTrustSignatureObservation, ...] = ()
    signature_source: str | None = None
    catalog_lookup_performed: bool = False
    catalog_hash_algorithm: str | None = None
    catalog_member_tag: str | None = None
    catalog_selected_index: int | None = None
    catalog_inventory_truncated: bool | None = None
    catalogs: tuple[WinTrustCatalogObservation, ...] = ()
    revocation_checked: bool = False
    network_requested: bool = False


@dataclass(frozen=True, slots=True)
class AuthenticodeTrustPolicy:
    policy_id: str = AUTHENTICODE_POLICY_ID
    network_access: str = "cache-only"
    revocation_mode: str = "not-checked"
    trust_store: str = "current Windows user and local-machine certificate stores"
    verification_time: str = (
        "Windows Generic Verify V2 default time and embedded timestamp policy"
    )
    signature_scope: str = (
        "embedded Authenticode signature with local Windows catalog fallback"
    )
    weak_digest_policy: str = "Windows trust policy with MD2 and MD4 disabled"

    @property
    def digest(self) -> str:
        payload = json.dumps(
            asdict(self),
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def to_dict(self) -> dict[str, object]:
        return {**asdict(self), "policy_digest": self.digest}


def online_authenticode_policy() -> AuthenticodeTrustPolicy:
    """Return the explicit, one-run Windows online revocation policy."""

    return AuthenticodeTrustPolicy(
        policy_id=AUTHENTICODE_ONLINE_POLICY_ID,
        network_access="online-revocation-allowed",
        revocation_mode="whole-chain-excluding-root",
    )


TrustAdapter = Callable[[Path], WinTrustObservation]


def verify_authenticode(
    path: str | os.PathLike[str],
    *,
    approve_trust_verification: bool,
    approve_network_access: bool = False,
    policy: AuthenticodeTrustPolicy | None = None,
    adapter: TrustAdapter | None = None,
) -> dict[str, object]:
    """Verify one staged PE snapshot under an explicit offline or online policy."""

    if not approve_trust_verification:
        raise AuthenticodeVerificationError(
            "offline Authenticode trust verification requires fresh approval"
        )
    target = Path(path).expanduser().absolute()
    before = _regular_file_stat(target)
    if before.st_size <= 0 or before.st_size > MAX_AUTHENTICODE_BYTES:
        raise AuthenticodeVerificationError(
            "Authenticode target must be between 1 byte and 512 MiB"
        )
    selected_policy = policy or AuthenticodeTrustPolicy()
    online_revocation = _policy_uses_online_revocation(selected_policy)
    if online_revocation and not approve_network_access:
        raise AuthenticodeVerificationError(
            "online Authenticode revocation checking requires fresh network approval"
        )
    if not online_revocation and approve_network_access:
        raise AuthenticodeVerificationError(
            "Authenticode network approval requires the online revocation policy"
        )
    active_adapter = adapter or (
        _default_wintrust_revocation_adapter
        if online_revocation
        else _default_wintrust_adapter
    )
    started_at = _utc_now()

    with tempfile.TemporaryDirectory(prefix="twilight-authenticode-") as directory:
        snapshot = Path(directory) / _safe_snapshot_name(target)
        source_sha256, copied_bytes = _copy_and_hash(target, snapshot)
        after = _regular_file_stat(target)
        if not _same_file_identity(before, after):
            raise AuthenticodeVerificationError(
                "Authenticode source changed while its verification snapshot was created"
            )
        try:
            snapshot.chmod(stat.S_IREAD)
        except OSError:
            pass
        observation = active_adapter(snapshot)
        snapshot_sha256, snapshot_bytes = _hash_regular_file(snapshot)
        if copied_bytes != snapshot_bytes or source_sha256 != snapshot_sha256:
            raise AuthenticodeVerificationError(
                "Authenticode verification snapshot changed during verification"
            )

    if not isinstance(observation.revocation_checked, bool):
        raise AuthenticodeVerificationError(
            "Authenticode adapter returned an invalid revocation-check state"
        )
    if not isinstance(observation.network_requested, bool):
        raise AuthenticodeVerificationError(
            "Authenticode adapter returned an invalid network-request state"
        )
    if observation.revocation_checked is not online_revocation:
        raise AuthenticodeVerificationError(
            "Authenticode adapter revocation state does not match the selected policy"
        )
    if observation.network_requested is not online_revocation:
        raise AuthenticodeVerificationError(
            "Authenticode adapter network state does not match the selected policy"
        )

    status, signature_valid, chain_trusted = _classify_observation(observation)
    trusted = status in {"trusted-offline", "trusted-current"}
    status_code = observation.status_code
    signature_source = observation.signature_source
    if signature_source is None:
        if not observation.available:
            signature_source = "unknown"
        elif status == "unsigned":
            signature_source = "none"
        else:
            # Preserve compatibility for custom adapters written before schema 1.4.
            signature_source = "embedded"
    if signature_source not in SUPPORTED_SIGNATURE_SOURCES:
        raise AuthenticodeVerificationError(
            "Authenticode adapter returned an invalid signature source"
        )
    if not isinstance(observation.catalog_lookup_performed, bool):
        raise AuthenticodeVerificationError(
            "Authenticode adapter returned an invalid catalog lookup state"
        )
    catalog_hash_algorithm = observation.catalog_hash_algorithm
    catalog_member_tag = observation.catalog_member_tag
    if signature_source == "catalog":
        expected_tag_lengths = {"SHA1": 40, "SHA256": 64}
        if (
            observation.catalog_lookup_performed is not True
            or catalog_hash_algorithm not in expected_tag_lengths
            or not isinstance(catalog_member_tag, str)
            or len(catalog_member_tag) != expected_tag_lengths[catalog_hash_algorithm]
            or re.fullmatch(r"[0-9a-f]+", catalog_member_tag) is None
        ):
            raise AuthenticodeVerificationError(
                "Authenticode adapter returned invalid catalog member evidence"
            )
    elif catalog_hash_algorithm is not None or catalog_member_tag is not None:
        raise AuthenticodeVerificationError(
            "Authenticode adapter returned catalog member evidence for a non-catalog signature"
        )
    if signature_source == "embedded" and observation.catalog_lookup_performed:
        raise AuthenticodeVerificationError(
            "Authenticode adapter performed catalog fallback for an embedded signature"
        )
    if signature_source == "none" and status != "unsigned":
        raise AuthenticodeVerificationError(
            "Authenticode adapter returned no signature source for a signed verdict"
        )
    signer_certificate_sha256 = observation.signer_certificate_sha256
    if signer_certificate_sha256 is not None and (
        not isinstance(signer_certificate_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", signer_certificate_sha256) is None
    ):
        raise AuthenticodeVerificationError(
            "Authenticode adapter returned an invalid signer certificate SHA-256"
        )
    signer_subject = observation.signer_subject
    if signer_subject is not None and (
        not isinstance(signer_subject, str)
        or not signer_subject
        or signer_subject != signer_subject.strip()
        or len(signer_subject) > MAX_SIGNER_SUBJECT_CHARS
        or any(ord(character) < 0x20 for character in signer_subject)
    ):
        raise AuthenticodeVerificationError(
            "Authenticode adapter returned an invalid signer subject"
        )
    signer_certificate_bytes = observation.signer_certificate_bytes
    if signer_certificate_bytes is not None and (
        isinstance(signer_certificate_bytes, bool)
        or not isinstance(signer_certificate_bytes, int)
        or not 1 <= signer_certificate_bytes <= MAX_SIGNER_CERTIFICATE_BYTES
    ):
        raise AuthenticodeVerificationError(
            "Authenticode adapter returned an invalid signer certificate size"
        )
    if observation.timestamp_present not in (True, False, None):
        raise AuthenticodeVerificationError(
            "Authenticode adapter returned an invalid timestamp state"
        )
    timestamp_signer_count = observation.timestamp_signer_count
    if timestamp_signer_count is not None and (
        isinstance(timestamp_signer_count, bool)
        or not isinstance(timestamp_signer_count, int)
        or not 0 <= timestamp_signer_count <= MAX_TIMESTAMP_SIGNERS
    ):
        raise AuthenticodeVerificationError(
            "Authenticode adapter returned an invalid timestamp signer count"
        )
    identity_fields = (
        signer_certificate_sha256,
        signer_certificate_bytes,
        signer_subject,
    )
    if any(value is not None for value in identity_fields) and not all(
        value is not None for value in identity_fields
    ):
        raise AuthenticodeVerificationError(
            "Authenticode adapter returned incomplete signer identity"
        )
    if observation.timestamp_present is None:
        if timestamp_signer_count is not None:
            raise AuthenticodeVerificationError(
                "Authenticode adapter returned an inconsistent timestamp state"
            )
    elif timestamp_signer_count is None or (
        observation.timestamp_present
        != (timestamp_signer_count > 0)
    ):
        raise AuthenticodeVerificationError(
            "Authenticode adapter returned an inconsistent timestamp state"
        )
    timestamp_identity_fields = (
        observation.timestamp_certificate_sha256,
        observation.timestamp_certificate_bytes,
        observation.timestamp_subject,
    )
    if any(value is not None for value in timestamp_identity_fields) and not all(
        value is not None for value in timestamp_identity_fields
    ):
        raise AuthenticodeVerificationError(
            "Authenticode adapter returned incomplete timestamp authority identity"
        )
    timestamp_certificate_sha256 = observation.timestamp_certificate_sha256
    if timestamp_certificate_sha256 is not None and (
        not isinstance(timestamp_certificate_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", timestamp_certificate_sha256) is None
    ):
        raise AuthenticodeVerificationError(
            "Authenticode adapter returned an invalid timestamp certificate SHA-256"
        )
    timestamp_certificate_bytes = observation.timestamp_certificate_bytes
    if timestamp_certificate_bytes is not None and (
        isinstance(timestamp_certificate_bytes, bool)
        or not isinstance(timestamp_certificate_bytes, int)
        or not 1 <= timestamp_certificate_bytes <= MAX_SIGNER_CERTIFICATE_BYTES
    ):
        raise AuthenticodeVerificationError(
            "Authenticode adapter returned an invalid timestamp certificate size"
        )
    timestamp_subject = observation.timestamp_subject
    if timestamp_subject is not None and (
        not isinstance(timestamp_subject, str)
        or not timestamp_subject
        or timestamp_subject != timestamp_subject.strip()
        or len(timestamp_subject) > MAX_SIGNER_SUBJECT_CHARS
        or any(ord(character) < 0x20 for character in timestamp_subject)
    ):
        raise AuthenticodeVerificationError(
            "Authenticode adapter returned an invalid timestamp subject"
        )
    if all(value is not None for value in timestamp_identity_fields):
        if observation.timestamp_present is not True:
            raise AuthenticodeVerificationError(
                "Authenticode adapter returned timestamp identity without a timestamp"
            )
    secondary_signature_count = observation.secondary_signature_count
    if secondary_signature_count is not None and (
        isinstance(secondary_signature_count, bool)
        or not isinstance(secondary_signature_count, int)
        or not 0 <= secondary_signature_count <= MAX_SECONDARY_SIGNATURES
    ):
        raise AuthenticodeVerificationError(
            "Authenticode adapter returned an invalid secondary signature count"
        )
    signature_rows: list[dict[str, object]] = []
    if observation.signatures:
        if secondary_signature_count is None:
            raise AuthenticodeVerificationError(
                "Authenticode adapter returned signatures without an inventory count"
            )
        if len(observation.signatures) != secondary_signature_count + 1:
            raise AuthenticodeVerificationError(
                "Authenticode adapter returned an incomplete signature inventory"
            )
        expected_indices = list(range(secondary_signature_count + 1))
        actual_indices = [row.index for row in observation.signatures]
        if actual_indices != expected_indices:
            raise AuthenticodeVerificationError(
                "Authenticode adapter returned non-canonical signature indices"
            )
        for row in observation.signatures:
            _validate_signature_observation(row)
            signature_rows.append(
                _signature_observation_document(
                    row,
                    revocation_checked=observation.revocation_checked,
                )
            )
    elif secondary_signature_count is not None:
        raise AuthenticodeVerificationError(
            "Authenticode adapter returned an empty signature inventory"
        )
    catalog_rows: list[dict[str, object]] = []
    catalog_inventory_truncated = observation.catalog_inventory_truncated
    catalog_selected_index = observation.catalog_selected_index
    if catalog_inventory_truncated is not None:
        if not isinstance(catalog_inventory_truncated, bool):
            raise AuthenticodeVerificationError(
                "Authenticode adapter returned an invalid catalog inventory state"
            )
        if not observation.catalog_lookup_performed:
            raise AuthenticodeVerificationError(
                "Authenticode adapter returned catalog inventory without lookup"
            )
        if len(observation.catalogs) > MAX_CATALOG_CANDIDATES:
            raise AuthenticodeVerificationError(
                "Authenticode adapter returned too many catalog candidates"
            )
        actual_catalog_indices = [row.index for row in observation.catalogs]
        if actual_catalog_indices != list(range(len(observation.catalogs))):
            raise AuthenticodeVerificationError(
                "Authenticode adapter returned non-canonical catalog indices"
            )
        for row in observation.catalogs:
            _validate_catalog_observation(row)
            catalog_rows.append(
                _catalog_observation_document(
                    row,
                    revocation_checked=observation.revocation_checked,
                )
            )
        if signature_source == "catalog":
            if (
                not catalog_rows
                or isinstance(catalog_selected_index, bool)
                or not isinstance(catalog_selected_index, int)
                or not 0 <= catalog_selected_index < len(catalog_rows)
            ):
                raise AuthenticodeVerificationError(
                    "Authenticode adapter returned an invalid selected catalog index"
                )
        elif catalog_selected_index is not None or catalog_rows:
            raise AuthenticodeVerificationError(
                "Authenticode adapter returned catalog candidates without a catalog verdict"
            )
    elif observation.catalogs or catalog_selected_index is not None:
        raise AuthenticodeVerificationError(
            "Authenticode adapter returned catalog rows without inventory state"
        )
    publisher_identity_extracted = all(
        value is not None for value in identity_fields
    )
    document = {
        "document_type": AUTHENTICODE_DOCUMENT_TYPE,
        "schema_version": AUTHENTICODE_SCHEMA_VERSION,
        "started_at": started_at,
        "verified_at": _utc_now(),
        "target": {
            "name": target.name,
            "bytes": copied_bytes,
            "sha256": source_sha256,
            "snapshot_sha256": snapshot_sha256,
            "source_identity_unchanged": True,
            "executed_by_twilight": False,
        },
        "approval": {
            "required": True,
            "approved_for_this_run": True,
            "network_required": online_revocation,
            "network_approved_for_this_run": (
                approve_network_access if online_revocation else False
            ),
            "stored_for_replay": False,
        },
        "policy": selected_policy.to_dict(),
        "adapter": {
            "name": observation.adapter,
            "available": observation.available,
            "status_code": (
                f"0x{status_code:08x}" if status_code is not None else ""
            ),
            "message": observation.message,
            "network_access": selected_policy.network_access,
            "target_executed": False,
        },
        "signature": {
            "source": signature_source,
            "catalog_lookup_performed": observation.catalog_lookup_performed,
            "catalog_match_found": signature_source == "catalog",
            "catalog_hash_algorithm": catalog_hash_algorithm,
            "catalog_member_tag": catalog_member_tag,
        },
        "verdict": {
            "status": status,
            "trusted": trusted,
            "signature_valid": signature_valid,
            "chain_trusted": chain_trusted,
            "revocation_checked": observation.revocation_checked,
            "publisher_identity_extracted": publisher_identity_extracted,
            "explanation": _verdict_explanation(status, signature_source),
        },
        "signer": {
            "leaf_certificate_sha256": signer_certificate_sha256,
            "leaf_certificate_bytes": signer_certificate_bytes,
            "subject": signer_subject,
            "timestamp_present": observation.timestamp_present,
            "timestamp_signer_count": timestamp_signer_count,
            "timestamp_leaf_certificate_sha256": timestamp_certificate_sha256,
            "timestamp_leaf_certificate_bytes": timestamp_certificate_bytes,
            "timestamp_subject": timestamp_subject,
            "identity_source": (
                observation.adapter if publisher_identity_extracted else None
            ),
        },
        "signature_inventory": {
            "supported": secondary_signature_count is not None,
            "primary_count": 1 if secondary_signature_count is not None else None,
            "secondary_count": secondary_signature_count,
            "total_count": (
                secondary_signature_count + 1
                if secondary_signature_count is not None
                else None
            ),
            "verified_count": len(signature_rows),
            "all_indices_verified": (
                len(signature_rows) == secondary_signature_count + 1
                if secondary_signature_count is not None
                else False
            ),
            "signatures": signature_rows,
        },
        "catalog_inventory": {
            "supported": catalog_inventory_truncated is not None,
            "candidate_count": (
                len(catalog_rows)
                if catalog_inventory_truncated is not None
                else None
            ),
            "selected_index": catalog_selected_index,
            "truncated": catalog_inventory_truncated,
            "verified_count": len(catalog_rows),
            "all_candidates_verified": (
                not catalog_inventory_truncated
                if catalog_inventory_truncated is not None
                else False
            ),
            "candidates": catalog_rows,
        },
        "boundary": {
            "point_in_time": True,
            "offline": not online_revocation,
            "network_requested": observation.network_requested,
            "target_executed": False,
            "temporary_snapshot_retained": False,
            "catalog_signature_checked": observation.catalog_lookup_performed,
            "catalog_candidates_enumerated": (
                catalog_inventory_truncated is not None
            ),
            "nested_signatures_enumerated": secondary_signature_count is not None,
            "timestamp_authority_identity_extracted": all(
                value is not None for value in timestamp_identity_fields
            ),
            "revocation_good_claimed": status == "trusted-current",
            "file_safety_claimed": False,
        },
        "limitations": ([
            "The verdict uses the mutable Windows trust stores and system time present on this host.",
            (
                "Windows was permitted to retrieve revocation data for the signer and chain excluding the root; a successful trusted-current verdict means the Windows Authenticode provider accepted that check, but TWILIGHT does not independently prove an OCSP/CRL server was contacted because Windows may reuse time-valid cache state."
                if online_revocation
                else "Revocation, OCSP, CRL, and fresh certificate downloads were not performed; trusted-offline does not mean not revoked."
            ),
            "The built-in adapter tries embedded Authenticode first and performs a local Windows catalog lookup only when the embedded path reports no supported signature; catalog verification uses the same selected revocation policy and enumerates at most 16 matching local catalogs.",
            "The built-in adapter hashes the selected primary signer's bounded leaf certificate DER and emits only its SHA-256, byte count, and normalized X.500 subject; certificate payloads and private keys are not retained.",
            "Timestamp authority identity is copied only from a bounded SGNR_TYPE_TIMESTAMP countersigner chain; its certificate payload is not retained and timestamp freshness still follows the selected offline Windows policy.",
            "Nested signatures are enumerated through WINTRUST_SIGNATURE_SETTINGS and each reported index is verified separately; this does not establish that every signer is an approved publisher unless a package policy pins or rejects it.",
            "A trusted signature identifies a signing trust decision, not whether the file is safe or non-malicious.",
        ]),
    }
    return document


def write_authenticode_verification_json(
    document: dict[str, object],
    destination: str | os.PathLike[str],
) -> Path:
    """Atomically write only a compatible Authenticode verification document."""

    from twilight.evidence_schema import require_compatible_document

    try:
        require_compatible_document(
            document,
            expected_families=("authenticode-verification",),
        )
    except ValueError as exc:
        raise AuthenticodeVerificationError(
            f"Authenticode verification report is invalid: {exc}"
        ) from exc
    path = Path(destination).expanduser()
    if path.suffix.casefold() != ".json":
        path = path.with_suffix(".json")
    if path.is_symlink():
        raise AuthenticodeVerificationError(
            "symbolic-link Authenticode report destinations are not replaced"
        )
    if path.exists():
        try:
            stat_result = path.stat(follow_symlinks=False)
            if (
                not stat.S_ISREG(stat_result.st_mode)
                or stat_result.st_size > MAX_AUTHENTICODE_REPORT_BYTES
            ):
                raise AuthenticodeVerificationError(
                    "existing Authenticode report is not a bounded regular file"
                )
            existing = json.loads(path.read_text(encoding="utf-8-sig"))
        except AuthenticodeVerificationError:
            raise
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise AuthenticodeVerificationError(
                "existing Authenticode report is not replaceable Twilight JSON"
            ) from exc
        if (
            not isinstance(existing, dict)
            or existing.get("document_type") != AUTHENTICODE_DOCUMENT_TYPE
            or existing.get("schema_version") != AUTHENTICODE_SCHEMA_VERSION
        ):
            raise AuthenticodeVerificationError(
                "existing destination is not a current Twilight Authenticode report"
            )
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    payload = (
        json.dumps(document, ensure_ascii=False, indent=2) + "\n"
    ).encode("utf-8")
    if len(payload) > MAX_AUTHENTICODE_REPORT_BYTES:
        raise AuthenticodeVerificationError(
            "Authenticode verification report exceeds the 4 MiB limit"
        )
    try:
        with temporary.open("xb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink()
    return path.resolve()


def _regular_file_stat(path: Path) -> os.stat_result:
    try:
        if path.is_symlink():
            raise AuthenticodeVerificationError(
                "symbolic-link Authenticode targets are not opened automatically"
            )
        result = path.stat(follow_symlinks=False)
    except AuthenticodeVerificationError:
        raise
    except OSError as exc:
        raise AuthenticodeVerificationError(
            f"Authenticode target could not be opened: {exc}"
        ) from exc
    if not stat.S_ISREG(result.st_mode):
        raise AuthenticodeVerificationError(
            "Authenticode target must be a regular file"
        )
    return result


def _copy_and_hash(source: Path, destination: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    total = 0
    try:
        with source.open("rb") as reader, destination.open("xb") as writer:
            while True:
                chunk = reader.read(_CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_AUTHENTICODE_BYTES:
                    raise AuthenticodeVerificationError(
                        "Authenticode target exceeds the 512 MiB limit"
                    )
                digest.update(chunk)
                writer.write(chunk)
            writer.flush()
            os.fsync(writer.fileno())
    except AuthenticodeVerificationError:
        raise
    except OSError as exc:
        raise AuthenticodeVerificationError(
            f"Authenticode snapshot could not be created: {exc}"
        ) from exc
    return digest.hexdigest(), total


def _hash_regular_file(path: Path) -> tuple[str, int]:
    result = _regular_file_stat(path)
    if result.st_size > MAX_AUTHENTICODE_BYTES:
        raise AuthenticodeVerificationError(
            "Authenticode verification snapshot exceeds the 512 MiB limit"
        )
    digest = hashlib.sha256()
    total = 0
    try:
        with path.open("rb") as stream:
            while True:
                chunk = stream.read(_CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_AUTHENTICODE_BYTES:
                    raise AuthenticodeVerificationError(
                        "Authenticode verification snapshot exceeds the 512 MiB limit"
                    )
                digest.update(chunk)
    except AuthenticodeVerificationError:
        raise
    except OSError as exc:
        raise AuthenticodeVerificationError(
            f"Authenticode verification snapshot could not be read: {exc}"
        ) from exc
    return digest.hexdigest(), total


def _same_file_identity(
    before: os.stat_result,
    after: os.stat_result,
) -> bool:
    return (
        before.st_size == after.st_size
        and before.st_mtime_ns == after.st_mtime_ns
        and getattr(before, "st_dev", None) == getattr(after, "st_dev", None)
        and getattr(before, "st_ino", None) == getattr(after, "st_ino", None)
    )


def _safe_snapshot_name(target: Path) -> str:
    suffix = target.suffix
    if not suffix or len(suffix) > 16 or any(
        character not in ".abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        for character in suffix
    ):
        suffix = ".bin"
    return "target" + suffix


def _classify_observation(
    observation: WinTrustObservation,
) -> tuple[str, bool | None, bool | None]:
    if not observation.available:
        return "unavailable", None, None
    if (
        observation.signature_source == "catalog"
        and observation.catalog_inventory_truncated is True
    ):
        return "catalog-inventory-incomplete", None, None
    status = observation.status_code
    if status == 0:
        return (
            "trusted-current" if observation.revocation_checked else "trusted-offline",
            True,
            True,
        )
    if status in {
        TRUST_E_NOSIGNATURE,
        TRUST_E_SUBJECT_FORM_UNKNOWN,
        TRUST_E_PROVIDER_UNKNOWN,
    }:
        return "unsigned", False, None
    if status == TRUST_E_BAD_DIGEST:
        return "invalid-signature", False, None
    if status in {CRYPT_E_NO_REVOCATION_CHECK, CRYPT_E_REVOCATION_OFFLINE}:
        return "revocation-unknown", None, None
    if status in {
        CERT_E_EXPIRED,
        CERT_E_UNTRUSTEDROOT,
        CERT_E_CHAINING,
        CERT_E_REVOKED,
        CERT_E_WRONG_USAGE,
        TRUST_E_EXPLICIT_DISTRUST,
        TRUST_E_SUBJECT_NOT_TRUSTED,
        CRYPT_E_SECURITY_SETTINGS,
    }:
        return "untrusted", None, False
    return "error", None, None


def _verdict_explanation(status: str, signature_source: str) -> str:
    explanation = {
        "trusted-current": (
            "Windows accepted the signature and chain while online revocation "
            "retrieval was allowed for the chain excluding its root."
        ),
        "trusted-offline": (
            "Windows accepted the signature and chain using local trust "
            "state only; revocation freshness was not checked."
        ),
        "unsigned": "Windows did not find a supported embedded or local catalog Authenticode signature.",
        "invalid-signature": "The signed digest does not match the staged file bytes.",
        "untrusted": "Windows rejected the signature or its certificate chain under local policy.",
        "revocation-unknown": "Windows could not determine revocation under the selected policy.",
        "catalog-inventory-incomplete": "The bounded local Catalog inventory was truncated, so no complete Catalog trust claim is made.",
        "unavailable": "The Windows WinVerifyTrust adapter is unavailable on this host.",
        "error": "Windows returned an unclassified trust-provider error.",
    }[status]
    if signature_source == "catalog":
        return f"Local Windows catalog member: {explanation}"
    if signature_source == "embedded":
        return f"Embedded Authenticode: {explanation}"
    return explanation


def _policy_uses_online_revocation(policy: AuthenticodeTrustPolicy) -> bool:
    offline = AuthenticodeTrustPolicy()
    online = online_authenticode_policy()
    if policy == offline:
        return False
    if policy == online:
        return True
    raise AuthenticodeVerificationError(
        "Authenticode policy must be the registered offline or online revocation contract"
    )


def _default_wintrust_adapter(path: Path) -> WinTrustObservation:
    if sys.platform != "win32":
        return WinTrustObservation(
            available=False,
            status_code=None,
            message="WinVerifyTrust is only available on Windows.",
        )
    try:
        return _winverifytrust(path, check_revocation=False)
    except (AttributeError, OSError, ValueError) as exc:
        return WinTrustObservation(
            available=False,
            status_code=None,
            message=f"WinVerifyTrust could not be initialized: {exc}",
        )


def _default_wintrust_revocation_adapter(path: Path) -> WinTrustObservation:
    if sys.platform != "win32":
        return WinTrustObservation(
            available=False,
            status_code=None,
            message="WinVerifyTrust is only available on Windows.",
            revocation_checked=True,
            network_requested=True,
        )
    try:
        return _winverifytrust(path, check_revocation=True)
    except (AttributeError, OSError, ValueError) as exc:
        return WinTrustObservation(
            available=False,
            status_code=None,
            message=f"WinVerifyTrust could not be initialized: {exc}",
            revocation_checked=True,
            network_requested=True,
        )


def _validate_signature_observation(
    observation: WinTrustSignatureObservation,
) -> None:
    if (
        isinstance(observation.index, bool)
        or not isinstance(observation.index, int)
        or not 0 <= observation.index <= MAX_SECONDARY_SIGNATURES
    ):
        raise AuthenticodeVerificationError(
            "Authenticode signature inventory contains an invalid index"
        )
    if (
        isinstance(observation.status_code, bool)
        or not isinstance(observation.status_code, int)
        or not 0 <= observation.status_code <= 0xFFFFFFFF
    ):
        raise AuthenticodeVerificationError(
            "Authenticode signature inventory contains an invalid status"
        )
    if re.fullmatch(r"[0-9a-f]{64}", observation.signer_certificate_sha256) is None:
        raise AuthenticodeVerificationError(
            "Authenticode signature inventory contains an invalid signer SHA-256"
        )
    if not 1 <= observation.signer_certificate_bytes <= MAX_SIGNER_CERTIFICATE_BYTES:
        raise AuthenticodeVerificationError(
            "Authenticode signature inventory contains an invalid signer size"
        )
    _validate_identity_subject(
        observation.signer_subject,
        "Authenticode signature inventory contains an invalid signer subject",
    )
    timestamp_fields = (
        observation.timestamp_certificate_sha256,
        observation.timestamp_certificate_bytes,
        observation.timestamp_subject,
    )
    if any(value is not None for value in timestamp_fields) and not all(
        value is not None for value in timestamp_fields
    ):
        raise AuthenticodeVerificationError(
            "Authenticode signature inventory contains partial timestamp identity"
        )
    if not 0 <= observation.timestamp_signer_count <= MAX_TIMESTAMP_SIGNERS:
        raise AuthenticodeVerificationError(
            "Authenticode signature inventory contains an invalid timestamp count"
        )
    if observation.timestamp_signer_count == 0 and any(
        value is not None for value in timestamp_fields
    ):
        raise AuthenticodeVerificationError(
            "Authenticode signature inventory contains timestamp identity without a timestamp"
        )
    if observation.timestamp_signer_count > 0:
        if not all(value is not None for value in timestamp_fields):
            raise AuthenticodeVerificationError(
                "Authenticode signature inventory omits timestamp authority identity"
            )
        if re.fullmatch(
            r"[0-9a-f]{64}",
            str(observation.timestamp_certificate_sha256),
        ) is None:
            raise AuthenticodeVerificationError(
                "Authenticode signature inventory contains an invalid timestamp SHA-256"
            )
        if not 1 <= int(observation.timestamp_certificate_bytes) <= MAX_SIGNER_CERTIFICATE_BYTES:
            raise AuthenticodeVerificationError(
                "Authenticode signature inventory contains an invalid timestamp size"
            )
        _validate_identity_subject(
            str(observation.timestamp_subject),
            "Authenticode signature inventory contains an invalid timestamp subject",
        )


def _validate_identity_subject(subject: str, message: str) -> None:
    if (
        not isinstance(subject, str)
        or not subject
        or subject != subject.strip()
        or len(subject) > MAX_SIGNER_SUBJECT_CHARS
        or any(ord(character) < 0x20 for character in subject)
    ):
        raise AuthenticodeVerificationError(message)


def _signature_observation_document(
    observation: WinTrustSignatureObservation,
    *,
    revocation_checked: bool = False,
) -> dict[str, object]:
    status, signature_valid, chain_trusted = _classify_observation(
        WinTrustObservation(
            available=True,
            status_code=observation.status_code,
            message="",
            revocation_checked=revocation_checked,
            network_requested=revocation_checked,
        )
    )
    return {
        "index": observation.index,
        "primary": observation.index == 0,
        "status_code": f"0x{observation.status_code:08x}",
        "status": status,
        "trusted": status in {"trusted-offline", "trusted-current"},
        "revocation_checked": revocation_checked,
        "signature_valid": signature_valid,
        "chain_trusted": chain_trusted,
        "leaf_certificate_sha256": observation.signer_certificate_sha256,
        "leaf_certificate_bytes": observation.signer_certificate_bytes,
        "subject": observation.signer_subject,
        "timestamp_present": observation.timestamp_signer_count > 0,
        "timestamp_signer_count": observation.timestamp_signer_count,
        "timestamp_leaf_certificate_sha256": (
            observation.timestamp_certificate_sha256
        ),
        "timestamp_leaf_certificate_bytes": (
            observation.timestamp_certificate_bytes
        ),
        "timestamp_subject": observation.timestamp_subject,
    }


def _validate_catalog_observation(
    observation: WinTrustCatalogObservation,
) -> None:
    if (
        isinstance(observation.index, bool)
        or not isinstance(observation.index, int)
        or not 0 <= observation.index < MAX_CATALOG_CANDIDATES
    ):
        raise AuthenticodeVerificationError(
            "Authenticode catalog inventory contains an invalid index"
        )
    if (
        isinstance(observation.status_code, bool)
        or not isinstance(observation.status_code, int)
        or not 0 <= observation.status_code <= 0xFFFFFFFF
    ):
        raise AuthenticodeVerificationError(
            "Authenticode catalog inventory contains an invalid status"
        )
    identity = (
        observation.signer_certificate_sha256,
        observation.signer_certificate_bytes,
        observation.signer_subject,
    )
    if any(value is not None for value in identity) and not all(
        value is not None for value in identity
    ):
        raise AuthenticodeVerificationError(
            "Authenticode catalog inventory contains partial signer identity"
        )
    if all(value is not None for value in identity):
        if re.fullmatch(
            r"[0-9a-f]{64}",
            str(observation.signer_certificate_sha256),
        ) is None:
            raise AuthenticodeVerificationError(
                "Authenticode catalog inventory contains an invalid signer SHA-256"
            )
        if not 1 <= int(observation.signer_certificate_bytes) <= MAX_SIGNER_CERTIFICATE_BYTES:
            raise AuthenticodeVerificationError(
                "Authenticode catalog inventory contains an invalid signer size"
            )
        _validate_identity_subject(
            str(observation.signer_subject),
            "Authenticode catalog inventory contains an invalid signer subject",
        )


def _catalog_observation_document(
    observation: WinTrustCatalogObservation,
    *,
    revocation_checked: bool = False,
) -> dict[str, object]:
    status, signature_valid, chain_trusted = _classify_observation(
        WinTrustObservation(
            available=True,
            status_code=observation.status_code,
            message="",
            signature_source="catalog",
            revocation_checked=revocation_checked,
            network_requested=revocation_checked,
        )
    )
    return {
        "index": observation.index,
        "status_code": f"0x{observation.status_code:08x}",
        "status": status,
        "trusted": status in {"trusted-offline", "trusted-current"},
        "revocation_checked": revocation_checked,
        "signature_valid": signature_valid,
        "chain_trusted": chain_trusted,
        "leaf_certificate_sha256": observation.signer_certificate_sha256,
        "leaf_certificate_bytes": observation.signer_certificate_bytes,
        "subject": observation.signer_subject,
    }


def _winverifytrust(
    path: Path,
    *,
    check_revocation: bool = False,
) -> WinTrustObservation:
    import ctypes
    from ctypes import wintypes

    class GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.DWORD),
            ("Data2", wintypes.WORD),
            ("Data3", wintypes.WORD),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    class WINTRUST_FILE_INFO(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("pcwszFilePath", wintypes.LPCWSTR),
            ("hFile", wintypes.HANDLE),
            ("pgKnownSubject", ctypes.c_void_p),
        ]

    class WINTRUST_CATALOG_INFO(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("dwCatalogVersion", wintypes.DWORD),
            ("pcwszCatalogFilePath", wintypes.LPCWSTR),
            ("pcwszMemberTag", wintypes.LPCWSTR),
            ("pcwszMemberFilePath", wintypes.LPCWSTR),
            ("hMemberFile", wintypes.HANDLE),
            ("pbCalculatedFileHash", ctypes.POINTER(ctypes.c_ubyte)),
            ("cbCalculatedFileHash", wintypes.DWORD),
            ("pcCatalogContext", ctypes.c_void_p),
            ("hCatAdmin", wintypes.HANDLE),
        ]

    class CATALOG_INFO(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("wszCatalogFile", wintypes.WCHAR * 260),
        ]

    class WINTRUST_DATA(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("pPolicyCallbackData", ctypes.c_void_p),
            ("pSIPClientData", ctypes.c_void_p),
            ("dwUIChoice", wintypes.DWORD),
            ("fdwRevocationChecks", wintypes.DWORD),
            ("dwUnionChoice", wintypes.DWORD),
            ("pFile", ctypes.c_void_p),
            ("dwStateAction", wintypes.DWORD),
            ("hWVTStateData", wintypes.HANDLE),
            ("pwszURLReference", wintypes.LPCWSTR),
            ("dwProvFlags", wintypes.DWORD),
            ("dwUIContext", wintypes.DWORD),
            ("pSignatureSettings", ctypes.c_void_p),
        ]

    class WINTRUST_SIGNATURE_SETTINGS(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("dwIndex", wintypes.DWORD),
            ("dwFlags", wintypes.DWORD),
            ("cSecondarySigs", wintypes.DWORD),
            ("dwVerifiedSigIndex", wintypes.DWORD),
            ("pCryptoPolicy", ctypes.c_void_p),
        ]

    action = GUID(
        0x00AAC56B,
        0xCD44,
        0x11D0,
        (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
    )
    library = ctypes.WinDLL("wintrust", use_last_error=True)
    function = library.WinVerifyTrust
    function.argtypes = [
        wintypes.HWND,
        ctypes.POINTER(GUID),
        ctypes.POINTER(WINTRUST_DATA),
    ]
    function.restype = ctypes.c_long

    def configure_policy(data: WINTRUST_DATA) -> None:
        data.fdwRevocationChecks = (
            1 if check_revocation else 0
        )  # WTD_REVOKE_WHOLECHAIN / WTD_REVOKE_NONE
        data.dwProvFlags = (
            (
                0x00000080  # WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
                if check_revocation
                else (
                    0x00000010  # WTD_REVOCATION_CHECK_NONE
                    | 0x00001000  # WTD_CACHE_ONLY_URL_RETRIEVAL
                )
            )
            | 0x00002000  # WTD_DISABLE_MD2_MD4
        )

    def verify_signature(
        index: int,
        *,
        query_secondary_count: bool,
    ) -> tuple[int, tuple[object, ...], int]:
        file_info = WINTRUST_FILE_INFO(
            ctypes.sizeof(WINTRUST_FILE_INFO),
            str(path),
            None,
            None,
        )
        settings = WINTRUST_SIGNATURE_SETTINGS()
        settings.cbStruct = ctypes.sizeof(WINTRUST_SIGNATURE_SETTINGS)
        settings.dwIndex = index
        settings.dwFlags = (
            0x00000002  # WSS_GET_SECONDARY_SIG_COUNT
            if query_secondary_count
            else 0x00000001  # WSS_VERIFY_SPECIFIC
        )
        data = WINTRUST_DATA()
        data.cbStruct = ctypes.sizeof(WINTRUST_DATA)
        data.dwUIChoice = 2  # WTD_UI_NONE
        configure_policy(data)
        data.dwUnionChoice = 1  # WTD_CHOICE_FILE
        data.pFile = ctypes.cast(ctypes.pointer(file_info), ctypes.c_void_p)
        data.dwStateAction = 1  # WTD_STATEACTION_VERIFY
        data.pSignatureSettings = ctypes.cast(
            ctypes.pointer(settings),
            ctypes.c_void_p,
        )
        raw_status = function(None, ctypes.byref(action), ctypes.byref(data))
        status_code = ctypes.c_uint32(raw_status).value
        extracted: tuple[object, ...] = (
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        try:
            extracted = _extract_wintrust_signer_state(
                library,
                data.hWVTStateData,
            )
            if not query_secondary_count and int(settings.dwVerifiedSigIndex) != index:
                raise ValueError(
                    "WinVerifyTrust verified a different signature index"
                )
            secondary_count = int(settings.cSecondarySigs)
        finally:
            try:
                data.dwStateAction = 2  # WTD_STATEACTION_CLOSE
                function(None, ctypes.byref(action), ctypes.byref(data))
            finally:
                data.hWVTStateData = None
        return status_code, extracted, secondary_count

    def verify_catalog(algorithm: str) -> WinTrustObservation | None:
        acquire_context = library.CryptCATAdminAcquireContext2
        acquire_context.argtypes = [
            ctypes.POINTER(wintypes.HANDLE),
            ctypes.c_void_p,
            wintypes.LPCWSTR,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        acquire_context.restype = wintypes.BOOL
        calculate_hash = library.CryptCATAdminCalcHashFromFileHandle2
        calculate_hash.argtypes = [
            wintypes.HANDLE,
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(ctypes.c_ubyte),
            wintypes.DWORD,
        ]
        calculate_hash.restype = wintypes.BOOL
        enumerate_catalog = library.CryptCATAdminEnumCatalogFromHash
        enumerate_catalog.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(ctypes.c_ubyte),
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
        ]
        enumerate_catalog.restype = wintypes.HANDLE
        catalog_path = library.CryptCATCatalogInfoFromContext
        catalog_path.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(CATALOG_INFO),
            wintypes.DWORD,
        ]
        catalog_path.restype = wintypes.BOOL
        release_catalog = library.CryptCATAdminReleaseCatalogContext
        release_catalog.argtypes = [
            wintypes.HANDLE,
            wintypes.HANDLE,
            wintypes.DWORD,
        ]
        release_catalog.restype = wintypes.BOOL
        release_context = library.CryptCATAdminReleaseContext
        release_context.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        release_context.restype = wintypes.BOOL

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        create_file = kernel32.CreateFileW
        create_file.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        create_file.restype = wintypes.HANDLE
        close_handle = kernel32.CloseHandle
        close_handle.argtypes = [wintypes.HANDLE]
        close_handle.restype = wintypes.BOOL

        admin = wintypes.HANDLE()
        if not acquire_context(
            ctypes.byref(admin),
            None,
            algorithm,
            None,
            0,
        ):
            raise OSError(
                ctypes.get_last_error(),
                f"CryptCATAdminAcquireContext2 failed for {algorithm}",
            )
        member_handle = create_file(
            str(path),
            0x80000000,  # GENERIC_READ
            0x00000007,  # FILE_SHARE_READ | WRITE | DELETE
            None,
            3,  # OPEN_EXISTING
            0x00000080,  # FILE_ATTRIBUTE_NORMAL
            None,
        )
        invalid_handle = ctypes.c_void_p(-1).value
        if not member_handle or member_handle == invalid_handle:
            release_context(admin, 0)
            raise OSError(
                ctypes.get_last_error(),
                "catalog member snapshot could not be opened",
            )
        last_catalog_context = wintypes.HANDLE()
        try:
            hash_size = wintypes.DWORD(0)
            if not calculate_hash(admin, member_handle, ctypes.byref(hash_size), None, 0):
                raise OSError(
                    ctypes.get_last_error(),
                    "catalog member hash size query failed",
                )
            if not 1 <= hash_size.value <= 128:
                raise ValueError("Windows returned an invalid catalog member hash size")
            hash_buffer = (ctypes.c_ubyte * hash_size.value)()
            if not calculate_hash(
                admin,
                member_handle,
                ctypes.byref(hash_size),
                hash_buffer,
                0,
            ):
                raise OSError(
                    ctypes.get_last_error(),
                    "catalog member hash calculation failed",
                )
            member_tag = bytes(hash_buffer[: hash_size.value]).hex()
            candidates: list[WinTrustCatalogObservation] = []
            selected_index: int | None = None
            selected_status: int | None = None
            selected_identity: tuple[object, ...] | None = None
            previous = wintypes.HANDLE()
            truncated = False
            while len(candidates) < MAX_CATALOG_CANDIDATES:
                catalog_context = enumerate_catalog(
                    admin,
                    hash_buffer,
                    hash_size.value,
                    0,
                    ctypes.byref(previous) if previous else None,
                )
                if not catalog_context:
                    break
                previous = wintypes.HANDLE(catalog_context)
                last_catalog_context = previous
                info = CATALOG_INFO()
                info.cbStruct = ctypes.sizeof(CATALOG_INFO)
                if not catalog_path(catalog_context, ctypes.byref(info), 0):
                    raise OSError(
                        ctypes.get_last_error(),
                        "catalog path lookup failed",
                    )
                catalog_info = WINTRUST_CATALOG_INFO()
                catalog_info.cbStruct = ctypes.sizeof(WINTRUST_CATALOG_INFO)
                catalog_info.pcwszCatalogFilePath = str(info.wszCatalogFile)
                catalog_info.pcwszMemberTag = member_tag.upper()
                catalog_info.pcwszMemberFilePath = str(path)
                catalog_info.hMemberFile = member_handle
                catalog_info.pbCalculatedFileHash = ctypes.cast(
                    hash_buffer,
                    ctypes.POINTER(ctypes.c_ubyte),
                )
                catalog_info.cbCalculatedFileHash = hash_size.value
                catalog_info.hCatAdmin = admin
                data = WINTRUST_DATA()
                data.cbStruct = ctypes.sizeof(WINTRUST_DATA)
                data.dwUIChoice = 2  # WTD_UI_NONE
                configure_policy(data)
                data.dwUnionChoice = 2  # WTD_CHOICE_CATALOG
                data.pFile = ctypes.cast(
                    ctypes.pointer(catalog_info),
                    ctypes.c_void_p,
                )
                data.dwStateAction = 1  # WTD_STATEACTION_VERIFY
                raw_status = function(None, ctypes.byref(action), ctypes.byref(data))
                status_code = ctypes.c_uint32(raw_status).value
                try:
                    extracted = _extract_wintrust_signer_state(
                        library,
                        data.hWVTStateData,
                    )
                finally:
                    try:
                        data.dwStateAction = 2  # WTD_STATEACTION_CLOSE
                        function(None, ctypes.byref(action), ctypes.byref(data))
                    finally:
                        data.hWVTStateData = None
                certificate_sha256, certificate_bytes, subject = extracted[:3]
                candidate_index = len(candidates)
                candidates.append(
                    WinTrustCatalogObservation(
                        index=candidate_index,
                        status_code=status_code,
                        signer_certificate_sha256=certificate_sha256,
                        signer_certificate_bytes=certificate_bytes,
                        signer_subject=subject,
                    )
                )
                if selected_index is None or (
                    status_code == 0 and selected_status != 0
                ):
                    selected_index = candidate_index
                    selected_status = status_code
                    selected_identity = extracted
            if len(candidates) == MAX_CATALOG_CANDIDATES:
                extra_context = enumerate_catalog(
                    admin,
                    hash_buffer,
                    hash_size.value,
                    0,
                    ctypes.byref(previous),
                )
                if extra_context:
                    truncated = True
                    previous = wintypes.HANDLE(extra_context)
                    last_catalog_context = previous
            if not candidates:
                return None
            if (
                selected_index is None
                or selected_status is None
                or selected_identity is None
            ):
                raise ValueError("Catalog inventory did not select a candidate")
            (
                certificate_sha256,
                certificate_bytes,
                subject,
                timestamp_present,
                timestamp_signer_count,
                timestamp_certificate_sha256,
                timestamp_certificate_bytes,
                timestamp_subject,
            ) = selected_identity
            return WinTrustObservation(
                available=True,
                status_code=selected_status,
                message=(
                    "Windows returned more than 16 matching local catalogs; "
                    "the bounded inventory is incomplete."
                    if truncated
                    else _wintrust_status_message(
                        selected_status,
                        check_revocation=check_revocation,
                    )
                ),
                signer_certificate_sha256=certificate_sha256,
                signer_certificate_bytes=certificate_bytes,
                signer_subject=subject,
                timestamp_present=timestamp_present,
                timestamp_signer_count=timestamp_signer_count,
                timestamp_certificate_sha256=timestamp_certificate_sha256,
                timestamp_certificate_bytes=timestamp_certificate_bytes,
                timestamp_subject=timestamp_subject,
                signature_source="catalog",
                catalog_lookup_performed=True,
                catalog_hash_algorithm=algorithm,
                catalog_member_tag=member_tag,
                catalog_selected_index=selected_index,
                catalog_inventory_truncated=truncated,
                catalogs=tuple(candidates),
                revocation_checked=check_revocation,
                network_requested=check_revocation,
            )
        finally:
            if last_catalog_context:
                release_catalog(admin, last_catalog_context, 0)
            close_handle(member_handle)
            release_context(admin, 0)

    status, primary, secondary_signature_count = verify_signature(
        0,
        query_secondary_count=True,
    )
    if not 0 <= secondary_signature_count <= MAX_SECONDARY_SIGNATURES:
        raise ValueError("WinVerifyTrust returned too many secondary signatures")
    if primary[0] is None:
        if secondary_signature_count != 0 or any(
            value is not None for value in primary
        ):
            raise ValueError(
                "WinVerifyTrust returned partial unsigned signature state"
            )
        if status in {
            TRUST_E_NOSIGNATURE,
            TRUST_E_SUBJECT_FORM_UNKNOWN,
            TRUST_E_PROVIDER_UNKNOWN,
        }:
            for algorithm in ("SHA256", "SHA1"):
                catalog_observation = verify_catalog(algorithm)
                if catalog_observation is not None:
                    return catalog_observation
            return WinTrustObservation(
                available=True,
                status_code=status,
                message=(
                    "Windows found no supported embedded signature or matching "
                    "local SHA-256/SHA-1 catalog member."
                ),
                signature_source="none",
                catalog_lookup_performed=True,
                catalog_inventory_truncated=False,
                revocation_checked=check_revocation,
                network_requested=check_revocation,
            )
        return WinTrustObservation(
            available=True,
            status_code=status,
            message=_wintrust_status_message(
                status,
                check_revocation=check_revocation,
            ),
            signature_source="embedded",
            revocation_checked=check_revocation,
            network_requested=check_revocation,
        )
    signature_observations: list[WinTrustSignatureObservation] = []
    for index in range(secondary_signature_count + 1):
        if index == 0:
            signature_status = status
            extracted = primary
        else:
            signature_status, extracted, _unused_count = verify_signature(
                index,
                query_secondary_count=False,
            )
        (
            certificate_sha256,
            certificate_bytes,
            subject,
            timestamp_present,
            timestamp_signer_count,
            timestamp_certificate_sha256,
            timestamp_certificate_bytes,
            timestamp_subject,
        ) = extracted
        if (
            certificate_sha256 is None
            or certificate_bytes is None
            or subject is None
            or timestamp_present is None
            or timestamp_signer_count is None
        ):
            raise ValueError(
                "WinVerifyTrust signature inventory is missing signer identity"
            )
        signature_observations.append(
            WinTrustSignatureObservation(
                index=index,
                status_code=signature_status,
                signer_certificate_sha256=str(certificate_sha256),
                signer_certificate_bytes=int(certificate_bytes),
                signer_subject=str(subject),
                timestamp_certificate_sha256=(
                    str(timestamp_certificate_sha256)
                    if timestamp_certificate_sha256 is not None
                    else None
                ),
                timestamp_certificate_bytes=(
                    int(timestamp_certificate_bytes)
                    if timestamp_certificate_bytes is not None
                    else None
                ),
                timestamp_subject=(
                    str(timestamp_subject)
                    if timestamp_subject is not None
                    else None
                ),
                timestamp_signer_count=int(timestamp_signer_count),
            )
        )
    (
        signer_certificate_sha256,
        signer_certificate_bytes,
        signer_subject,
        timestamp_present,
        timestamp_signer_count,
        timestamp_certificate_sha256,
        timestamp_certificate_bytes,
        timestamp_subject,
    ) = primary
    return WinTrustObservation(
        available=True,
        status_code=status,
        message=_wintrust_status_message(
            status,
            check_revocation=check_revocation,
        ),
        signer_certificate_sha256=signer_certificate_sha256,
        signer_certificate_bytes=signer_certificate_bytes,
        signer_subject=signer_subject,
        timestamp_present=timestamp_present,
        timestamp_signer_count=timestamp_signer_count,
        timestamp_certificate_sha256=timestamp_certificate_sha256,
        timestamp_certificate_bytes=timestamp_certificate_bytes,
        timestamp_subject=timestamp_subject,
        secondary_signature_count=secondary_signature_count,
        signatures=tuple(signature_observations),
        signature_source="embedded",
        revocation_checked=check_revocation,
        network_requested=check_revocation,
    )


def _extract_wintrust_signer_state(
    wintrust_library: object,
    state_data: object,
) -> tuple[
    str | None,
    int | None,
    str | None,
    bool | None,
    int | None,
    str | None,
    int | None,
    str | None,
]:
    """Copy bounded primary-signer facts while WinVerifyTrust state is alive."""

    if not state_data:
        return None, None, None, None, None, None, None, None

    import ctypes
    from ctypes import wintypes

    class CERT_CONTEXT(ctypes.Structure):
        _fields_ = [
            ("dwCertEncodingType", wintypes.DWORD),
            ("pbCertEncoded", ctypes.POINTER(ctypes.c_ubyte)),
            ("cbCertEncoded", wintypes.DWORD),
            ("pCertInfo", ctypes.c_void_p),
            ("hCertStore", wintypes.HANDLE),
        ]

    class CRYPT_PROVIDER_CERT(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("pCert", ctypes.POINTER(CERT_CONTEXT)),
            ("fCommercial", wintypes.BOOL),
            ("fTrustedRoot", wintypes.BOOL),
            ("fSelfSigned", wintypes.BOOL),
            ("fTestCert", wintypes.BOOL),
            ("dwRevokedReason", wintypes.DWORD),
            ("dwConfidence", wintypes.DWORD),
            ("dwError", wintypes.DWORD),
            ("pTrustListContext", ctypes.c_void_p),
            ("fTrustListSignerCert", wintypes.BOOL),
            ("pCtlContext", ctypes.c_void_p),
            ("dwCtlError", wintypes.DWORD),
            ("fIsCyclic", wintypes.BOOL),
            ("pChainElement", ctypes.c_void_p),
        ]

    class CRYPT_PROVIDER_SGNR(ctypes.Structure):
        pass

    CRYPT_PROVIDER_SGNR._fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("sftVerifyAsOf", wintypes.FILETIME),
        ("csCertChain", wintypes.DWORD),
        ("pasCertChain", ctypes.POINTER(CRYPT_PROVIDER_CERT)),
        ("dwSignerType", wintypes.DWORD),
        ("psSigner", ctypes.c_void_p),
        ("dwError", wintypes.DWORD),
        ("csCounterSigners", wintypes.DWORD),
        ("pasCounterSigners", ctypes.POINTER(CRYPT_PROVIDER_SGNR)),
        ("pChainContext", ctypes.c_void_p),
    ]

    provider_helper = wintrust_library.WTHelperProvDataFromStateData
    provider_helper.argtypes = [wintypes.HANDLE]
    provider_helper.restype = ctypes.c_void_p
    signer_helper = wintrust_library.WTHelperGetProvSignerFromChain
    signer_helper.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.BOOL,
        wintypes.DWORD,
    ]
    signer_helper.restype = ctypes.POINTER(CRYPT_PROVIDER_SGNR)

    provider = provider_helper(state_data)
    if not provider:
        return None, None, None, None, None, None, None, None
    signer_pointer = signer_helper(provider, 0, False, 0)
    if not signer_pointer:
        return None, None, None, None, None, None, None, None
    signer = signer_pointer.contents
    if signer.cbStruct < ctypes.sizeof(CRYPT_PROVIDER_SGNR):
        raise ValueError("WinVerifyTrust returned a truncated signer structure")
    if not 1 <= signer.csCertChain <= MAX_PROVIDER_CERTIFICATES:
        raise ValueError("WinVerifyTrust returned an invalid signer certificate chain")
    if not signer.pasCertChain:
        raise ValueError("WinVerifyTrust signer certificate chain is missing")
    certificate_sha256, certificate_bytes, subject = (
        _provider_certificate_identity(
            signer.pasCertChain[0],
            CRYPT_PROVIDER_CERT,
            CERT_CONTEXT,
        )
    )

    timestamp_count = int(signer.csCounterSigners)
    if not 0 <= timestamp_count <= MAX_TIMESTAMP_SIGNERS:
        raise ValueError("WinVerifyTrust returned too many timestamp signers")
    recognized_timestamps = 0
    timestamp_certificate_sha256 = None
    timestamp_certificate_bytes = None
    timestamp_subject = None
    for index in range(timestamp_count):
        counter_pointer = signer_helper(provider, 0, True, index)
        if not counter_pointer:
            raise ValueError("WinVerifyTrust timestamp signer state is incomplete")
        counter_signer = counter_pointer.contents
        if counter_signer.cbStruct < ctypes.sizeof(CRYPT_PROVIDER_SGNR):
            raise ValueError("WinVerifyTrust returned a truncated timestamp signer")
        if counter_signer.dwSignerType == 0x00000010:  # SGNR_TYPE_TIMESTAMP
            recognized_timestamps += 1
            if (
                timestamp_certificate_sha256 is None
                and 1 <= counter_signer.csCertChain <= MAX_PROVIDER_CERTIFICATES
                and counter_signer.pasCertChain
            ):
                (
                    timestamp_certificate_sha256,
                    timestamp_certificate_bytes,
                    timestamp_subject,
                ) = _provider_certificate_identity(
                    counter_signer.pasCertChain[0],
                    CRYPT_PROVIDER_CERT,
                    CERT_CONTEXT,
                )
    if recognized_timestamps > 0 and timestamp_certificate_sha256 is None:
        raise ValueError("WinVerifyTrust timestamp authority chain is missing")

    return (
        certificate_sha256,
        certificate_bytes,
        subject,
        recognized_timestamps > 0,
        recognized_timestamps,
        timestamp_certificate_sha256,
        timestamp_certificate_bytes,
        timestamp_subject,
    )


def _provider_certificate_identity(
    provider_certificate: object,
    provider_certificate_type: type[object],
    certificate_context_type: type[object],
) -> tuple[str, int, str]:
    import ctypes

    if provider_certificate.cbStruct < ctypes.sizeof(provider_certificate_type):
        raise ValueError("WinVerifyTrust returned a truncated certificate structure")
    if not provider_certificate.pCert:
        raise ValueError("WinVerifyTrust leaf certificate context is missing")
    certificate_context = provider_certificate.pCert.contents
    certificate_bytes = int(certificate_context.cbCertEncoded)
    if (
        not 1 <= certificate_bytes <= MAX_SIGNER_CERTIFICATE_BYTES
        or not certificate_context.pbCertEncoded
    ):
        raise ValueError("WinVerifyTrust leaf certificate DER is invalid or too large")
    encoded = ctypes.string_at(
        certificate_context.pbCertEncoded,
        certificate_bytes,
    )
    return (
        hashlib.sha256(encoded).hexdigest(),
        certificate_bytes,
        _wintrust_certificate_subject(
            provider_certificate.pCert,
            certificate_context_type,
        ),
    )


def _wintrust_certificate_subject(
    certificate_context: object,
    context_type: type[object],
) -> str:
    import ctypes
    from ctypes import wintypes

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    get_name = crypt32.CertGetNameStringW
    get_name.argtypes = [
        ctypes.POINTER(context_type),
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.LPWSTR,
        wintypes.DWORD,
    ]
    get_name.restype = wintypes.DWORD
    string_type = wintypes.DWORD(
        0x00000003  # CERT_X500_NAME_STR
        | 0x02000000  # CERT_NAME_STR_REVERSE_FLAG
    )
    required = int(
        get_name(
            certificate_context,
            2,  # CERT_NAME_RDN_TYPE
            0,
            ctypes.byref(string_type),
            None,
            0,
        )
    )
    if not 2 <= required <= MAX_SIGNER_SUBJECT_CHARS + 1:
        raise ValueError("WinVerifyTrust signer subject is missing or too large")
    buffer = ctypes.create_unicode_buffer(required)
    written = int(
        get_name(
            certificate_context,
            2,
            0,
            ctypes.byref(string_type),
            buffer,
            required,
        )
    )
    subject = buffer.value
    if written != required or not subject or subject != subject.strip():
        raise ValueError("WinVerifyTrust signer subject could not be normalized")
    if len(subject) > MAX_SIGNER_SUBJECT_CHARS or any(
        ord(character) < 0x20 for character in subject
    ):
        raise ValueError("WinVerifyTrust signer subject is invalid")
    return subject


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
