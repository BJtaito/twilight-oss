from __future__ import annotations

import hashlib
import json
import struct
import sys
import zlib
from pathlib import Path
from typing import Mapping


APPLICATION_ICON_DOCUMENT_TYPE = "twilight-application-icon"
APPLICATION_ICON_SCHEMA_VERSION = "1.0"
APPLICATION_ICON_METADATA = Path("assets/twilight-icon.json")
MAX_APPLICATION_ICON_METADATA_BYTES = 64 * 1024
MAX_APPLICATION_ICON_BYTES = 2 * 1024 * 1024
EXPECTED_WINDOWS_ICON_SIZES = (256, 128, 64, 48, 32, 24, 16)
_SHA256_CHARS = frozenset("0123456789abcdef")


class ApplicationIdentityError(ValueError):
    """Raised when application icon metadata or bytes are not trustworthy."""


def load_application_identity(root: str | Path) -> dict[str, object]:
    base = Path(root).expanduser().absolute()
    metadata_path = base / APPLICATION_ICON_METADATA
    raw = _read_regular_file(
        metadata_path,
        maximum=MAX_APPLICATION_ICON_METADATA_BYTES,
        context="application icon metadata",
    )
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ApplicationIdentityError(
            f"application icon metadata is not bounded UTF-8 JSON: {exc}"
        ) from exc
    validated = validate_application_identity(document)
    master = validated["master"]
    windows = validated["windows"]
    master_path = _identity_path(base, master["path"], "master")
    windows_path = _identity_path(base, windows["path"], "windows")
    master_bytes = _read_regular_file(
        master_path,
        maximum=MAX_APPLICATION_ICON_BYTES,
        context="application icon PNG",
    )
    windows_bytes = _read_regular_file(
        windows_path,
        maximum=MAX_APPLICATION_ICON_BYTES,
        context="application icon ICO",
    )
    _match_file(master, master_bytes, "master")
    _match_file(windows, windows_bytes, "windows")
    _validate_png(master_bytes, master)
    _validate_ico(windows_bytes, windows)
    result = dict(validated)
    result["metadata_path"] = str(metadata_path)
    result["master_path"] = str(master_path)
    result["windows_path"] = str(windows_path)
    return result


def validate_application_identity(
    document: object,
) -> dict[str, object]:
    if not isinstance(document, dict):
        raise ApplicationIdentityError(
            "application icon metadata root must be an object"
        )
    if document.get("document_type") != APPLICATION_ICON_DOCUMENT_TYPE:
        raise ApplicationIdentityError(
            "application icon document_type is not recognized"
        )
    if document.get("schema_version") != APPLICATION_ICON_SCHEMA_VERSION:
        raise ApplicationIdentityError(
            "application icon schema_version is not supported"
        )
    if document.get("application_name") != "TWILIGHT":
        raise ApplicationIdentityError(
            "application icon name must be TWILIGHT"
        )
    master = _mapping(document, "master")
    windows = _mapping(document, "windows")
    product = _mapping(document, "product")
    boundary = _mapping(document, "boundary")
    _validate_asset(
        master,
        path="assets/twilight-icon.png",
        context="master",
    )
    _validate_asset(
        windows,
        path="assets/twilight.ico",
        context="windows",
    )
    for field in ("width", "height"):
        if master.get(field) != 1254:
            raise ApplicationIdentityError(
                f"application icon master {field} must be 1254"
            )
    if master.get("color_type") != "rgba":
        raise ApplicationIdentityError(
            "application icon master must declare RGBA"
        )
    sizes = windows.get("sizes")
    if sizes != list(EXPECTED_WINDOWS_ICON_SIZES):
        raise ApplicationIdentityError(
            "Windows icon sizes do not match the required multi-size set"
        )
    expected_product = {
        "company_name": "TWILIGHT",
        "product_name": "TWILIGHT Security Analysis Workbench",
        "gui_description": "TWILIGHT Security Analysis Workbench",
        "cli_description": "TWILIGHT Security Analysis CLI",
    }
    if product != expected_product:
        raise ApplicationIdentityError(
            "Windows product identity fields are not recognized"
        )
    for field in (
        "icon_is_publisher_authentication",
        "icon_is_code_signature",
        "product_metadata_is_release_trust",
    ):
        if boundary.get(field) is not False:
            raise ApplicationIdentityError(
                f"application icon boundary requires {field}=false"
            )
    return dict(document)


def locate_application_icon() -> Path | None:
    candidates: list[Path] = []
    bundle_root = getattr(sys, "_MEIPASS", None)
    if isinstance(bundle_root, str) and bundle_root:
        candidates.append(Path(bundle_root) / "twilight")
    executable = Path(sys.executable).absolute()
    candidates.extend(
        (
            executable.parent,
            executable.parent.parent,
            Path(__file__).parents[2],
        )
    )
    seen: set[str] = set()
    for candidate in candidates:
        key = str(candidate).casefold()
        if key in seen:
            continue
        seen.add(key)
        try:
            identity = load_application_identity(candidate)
        except (ApplicationIdentityError, OSError):
            continue
        return Path(str(identity["master_path"]))
    return None


def _validate_asset(
    asset: Mapping[str, object],
    *,
    path: str,
    context: str,
) -> None:
    if asset.get("path") != path:
        raise ApplicationIdentityError(
            f"application icon {context} path is not recognized"
        )
    digest = asset.get("sha256")
    if (
        not isinstance(digest, str)
        or len(digest) != 64
        or any(character not in _SHA256_CHARS for character in digest)
    ):
        raise ApplicationIdentityError(
            f"application icon {context} SHA-256 is invalid"
        )
    size = asset.get("bytes")
    if (
        isinstance(size, bool)
        or not isinstance(size, int)
        or not 1 <= size <= MAX_APPLICATION_ICON_BYTES
    ):
        raise ApplicationIdentityError(
            f"application icon {context} byte count is invalid"
        )


def _identity_path(base: Path, value: object, context: str) -> Path:
    if not isinstance(value, str):
        raise ApplicationIdentityError(
            f"application icon {context} path is invalid"
        )
    path = base.joinpath(*value.split("/"))
    if path.is_symlink():
        raise ApplicationIdentityError(
            f"application icon {context} must not be a symbolic link"
        )
    return path


def _read_regular_file(
    path: Path,
    *,
    maximum: int,
    context: str,
) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ApplicationIdentityError(
            f"{context} must be a regular file"
        )
    size = path.stat().st_size
    if not 1 <= size <= maximum:
        raise ApplicationIdentityError(
            f"{context} exceeds its byte boundary"
        )
    raw = path.read_bytes()
    if len(raw) != size:
        raise ApplicationIdentityError(
            f"{context} changed while it was read"
        )
    return raw


def _match_file(
    descriptor: Mapping[str, object],
    raw: bytes,
    context: str,
) -> None:
    if len(raw) != descriptor.get("bytes"):
        raise ApplicationIdentityError(
            f"application icon {context} size does not match metadata"
        )
    if hashlib.sha256(raw).hexdigest() != descriptor.get("sha256"):
        raise ApplicationIdentityError(
            f"application icon {context} hash does not match metadata"
        )


def _validate_png(
    raw: bytes,
    descriptor: Mapping[str, object],
) -> None:
    width, height, bit_depth, color_type = _validate_png_bytes(
        raw,
        context="application icon master",
    )
    if (
        width != descriptor.get("width")
        or height != descriptor.get("height")
        or bit_depth != 8
        or color_type != 6
    ):
        raise ApplicationIdentityError(
            "application icon PNG dimensions or RGBA format do not match"
        )


def _validate_png_bytes(
    raw: bytes,
    *,
    context: str,
) -> tuple[int, int, int, int]:
    if len(raw) < 45 or raw[:8] != b"\x89PNG\r\n\x1a\n":
        raise ApplicationIdentityError(f"{context} is not a complete PNG")
    cursor = 8
    dimensions: tuple[int, int, int, int] | None = None
    saw_iend = False
    chunk_index = 0
    while cursor < len(raw):
        if cursor + 12 > len(raw):
            raise ApplicationIdentityError(f"{context} PNG chunk is truncated")
        length = struct.unpack_from(">I", raw, cursor)[0]
        kind = raw[cursor + 4 : cursor + 8]
        end = cursor + 12 + length
        if end > len(raw):
            raise ApplicationIdentityError(f"{context} PNG chunk exceeds the file")
        payload = raw[cursor + 8 : cursor + 8 + length]
        expected_crc = struct.unpack_from(">I", raw, cursor + 8 + length)[0]
        actual_crc = zlib.crc32(kind)
        actual_crc = zlib.crc32(payload, actual_crc) & 0xFFFFFFFF
        if expected_crc != actual_crc:
            raise ApplicationIdentityError(f"{context} PNG chunk CRC is invalid")
        if chunk_index == 0:
            if kind != b"IHDR" or length != 13:
                raise ApplicationIdentityError(
                    f"{context} PNG lacks a canonical IHDR"
                )
            width, height, bit_depth, color_type = struct.unpack_from(
                ">IIBB",
                payload,
            )
            dimensions = (width, height, bit_depth, color_type)
        elif kind == b"IHDR":
            raise ApplicationIdentityError(f"{context} PNG repeats IHDR")
        if kind == b"IEND":
            if length != 0 or end != len(raw):
                raise ApplicationIdentityError(
                    f"{context} PNG has an invalid IEND boundary"
                )
            saw_iend = True
            cursor = end
            break
        cursor = end
        chunk_index += 1
    if not saw_iend or dimensions is None or cursor != len(raw):
        raise ApplicationIdentityError(f"{context} PNG is incomplete")
    return dimensions


def _validate_ico(
    raw: bytes,
    descriptor: Mapping[str, object],
) -> None:
    if len(raw) < 6:
        raise ApplicationIdentityError(
            "Windows icon header is truncated"
        )
    reserved, icon_type, count = struct.unpack_from("<HHH", raw)
    if reserved != 0 or icon_type != 1 or count != len(
        EXPECTED_WINDOWS_ICON_SIZES
    ):
        raise ApplicationIdentityError(
            "Windows icon directory header is invalid"
        )
    if 6 + count * 16 > len(raw):
        raise ApplicationIdentityError(
            "Windows icon directory is truncated"
        )
    sizes: list[int] = []
    ranges: list[tuple[int, int]] = []
    for index in range(count):
        offset = 6 + index * 16
        width = raw[offset] or 256
        height = raw[offset + 1] or 256
        if width != height:
            raise ApplicationIdentityError(
                "Windows icon entry must be square"
            )
        planes, bit_count = struct.unpack_from("<HH", raw, offset + 4)
        if planes != 1 or bit_count != 32:
            raise ApplicationIdentityError(
                "Windows icon entries must declare one 32-bit image plane"
            )
        payload_size, payload_offset = struct.unpack_from(
            "<II",
            raw,
            offset + 8,
        )
        end = payload_offset + payload_size
        if (
            payload_size <= 0
            or payload_offset < 6 + count * 16
            or end > len(raw)
        ):
            raise ApplicationIdentityError(
                "Windows icon entry range is invalid"
            )
        _validate_ico_payload(
            raw[payload_offset:end],
            size=width,
        )
        sizes.append(width)
        ranges.append((payload_offset, end))
    if sizes != descriptor.get("sizes"):
        raise ApplicationIdentityError(
            "Windows icon directory sizes do not match metadata"
        )
    ordered = sorted(ranges)
    if any(
        current[0] < previous[1]
        for previous, current in zip(ordered, ordered[1:])
    ):
        raise ApplicationIdentityError(
            "Windows icon entries overlap"
        )


def _validate_ico_payload(raw: bytes, *, size: int) -> None:
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        width, height, bit_depth, color_type = _validate_png_bytes(
            raw,
            context=f"Windows {size}px icon entry",
        )
        if (
            width != size
            or height != size
            or bit_depth != 8
            or color_type != 6
        ):
            raise ApplicationIdentityError(
                "Windows PNG icon payload dimensions or RGBA format do not match"
            )
        return
    if len(raw) < 40:
        raise ApplicationIdentityError("Windows DIB icon payload is truncated")
    (
        header_size,
        width,
        doubled_height,
        planes,
        bit_count,
        compression,
        image_bytes,
    ) = struct.unpack_from("<IiiHHII", raw)
    xor_bytes = size * size * 4
    mask_row_bytes = ((size + 31) // 32) * 4
    expected_bytes = 40 + xor_bytes + mask_row_bytes * size
    if (
        header_size != 40
        or width != size
        or doubled_height != size * 2
        or planes != 1
        or bit_count != 32
        or compression != 0
        or image_bytes != xor_bytes
        or len(raw) != expected_bytes
    ):
        raise ApplicationIdentityError(
            "Windows DIB icon payload dimensions or pixel boundary do not match"
        )


def _mapping(
    document: Mapping[str, object],
    field: str,
) -> Mapping[str, object]:
    value = document.get(field)
    if not isinstance(value, Mapping):
        raise ApplicationIdentityError(
            f"application icon {field} must be an object"
        )
    return value
