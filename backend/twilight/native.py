from __future__ import annotations

import hashlib
import math
import os
import platform
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol


TW_ABI_VERSION = 2


@dataclass(frozen=True, slots=True)
class NativeScanResult:
    file_size: int
    sha256: str
    entropy: float
    ascii_string_count: int


@dataclass(frozen=True, slots=True)
class NativePeSection:
    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    characteristics: int
    entropy: float
    is_truncated: bool


@dataclass(frozen=True, slots=True)
class NativePeResult:
    file_size: int
    machine: int
    optional_magic: int
    characteristics: int
    coff_timestamp: int
    image_base: int
    entry_point_rva: int
    section_alignment: int
    file_alignment: int
    size_of_image: int
    size_of_headers: int
    subsystem: int
    dll_characteristics: int
    warning_flags: int
    overlay_offset: int
    overlay_size: int
    sections: tuple[NativePeSection, ...]


class Scanner(Protocol):
    backend_name: str

    def scan_file(self, path: Path, min_ascii_string_length: int = 4) -> NativeScanResult: ...


class PythonScanner:
    """Read-only fallback used until the native library is available."""

    backend_name = "python-fallback"

    def scan_file(self, path: Path, min_ascii_string_length: int = 4) -> NativeScanResult:
        digest = hashlib.sha256()
        frequencies = [0] * 256
        size = 0
        string_count = 0
        printable_run = 0

        with path.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
                size += len(chunk)
                for byte in chunk:
                    frequencies[byte] += 1
                    if 0x20 <= byte <= 0x7E:
                        printable_run += 1
                    else:
                        if printable_run >= min_ascii_string_length:
                            string_count += 1
                        printable_run = 0

        if printable_run >= min_ascii_string_length:
            string_count += 1

        entropy = 0.0
        if size:
            for count in frequencies:
                if count:
                    probability = count / size
                    entropy -= probability * math.log2(probability)

        return NativeScanResult(size, digest.hexdigest(), entropy, string_count)


class CffiScanner:
    backend_name = "c-native"

    def __init__(self, library_path: Path):
        from cffi import FFI

        ffi = FFI()
        ffi.cdef(
            """
            typedef int tw_status;
            typedef struct tw_scan_result tw_scan_result;
            typedef struct tw_pe_result tw_pe_result;
            typedef struct tw_scan_options {
                unsigned int abi_version;
                unsigned int min_ascii_string_length;
                unsigned int flags;
            } tw_scan_options;

            unsigned int tw_abi_version(void);
            tw_status tw_scan_file(const char *, const tw_scan_options *, tw_scan_result **);
            void tw_scan_result_free(tw_scan_result *);
            unsigned long long tw_scan_result_file_size(const tw_scan_result *);
            double tw_scan_result_entropy(const tw_scan_result *);
            unsigned long long tw_scan_result_ascii_string_count(const tw_scan_result *);
            const char *tw_scan_result_sha256(const tw_scan_result *);

            tw_status tw_pe_analyze_file(const char *, tw_pe_result **);
            void tw_pe_result_free(tw_pe_result *);
            unsigned long long tw_pe_result_file_size(const tw_pe_result *);
            unsigned short tw_pe_result_machine(const tw_pe_result *);
            unsigned short tw_pe_result_optional_magic(const tw_pe_result *);
            unsigned short tw_pe_result_characteristics(const tw_pe_result *);
            unsigned int tw_pe_result_coff_timestamp(const tw_pe_result *);
            unsigned long long tw_pe_result_image_base(const tw_pe_result *);
            unsigned int tw_pe_result_entry_point_rva(const tw_pe_result *);
            unsigned int tw_pe_result_section_alignment(const tw_pe_result *);
            unsigned int tw_pe_result_file_alignment(const tw_pe_result *);
            unsigned int tw_pe_result_size_of_image(const tw_pe_result *);
            unsigned int tw_pe_result_size_of_headers(const tw_pe_result *);
            unsigned short tw_pe_result_subsystem(const tw_pe_result *);
            unsigned short tw_pe_result_dll_characteristics(const tw_pe_result *);
            unsigned int tw_pe_result_warning_flags(const tw_pe_result *);
            unsigned long long tw_pe_result_overlay_offset(const tw_pe_result *);
            unsigned long long tw_pe_result_overlay_size(const tw_pe_result *);
            unsigned short tw_pe_result_section_count(const tw_pe_result *);
            const char *tw_pe_result_section_name(const tw_pe_result *, unsigned short);
            unsigned int tw_pe_result_section_virtual_address(const tw_pe_result *, unsigned short);
            unsigned int tw_pe_result_section_virtual_size(const tw_pe_result *, unsigned short);
            unsigned int tw_pe_result_section_raw_offset(const tw_pe_result *, unsigned short);
            unsigned int tw_pe_result_section_raw_size(const tw_pe_result *, unsigned short);
            unsigned int tw_pe_result_section_characteristics(const tw_pe_result *, unsigned short);
            double tw_pe_result_section_entropy(const tw_pe_result *, unsigned short);
            unsigned char tw_pe_result_section_is_truncated(const tw_pe_result *, unsigned short);
            const char *tw_last_error(void);
            """
        )
        library = ffi.dlopen(str(library_path))
        if library.tw_abi_version() != TW_ABI_VERSION:
            raise RuntimeError(
                f"TWILIGHT native ABI mismatch: expected {TW_ABI_VERSION}, "
                f"got {library.tw_abi_version()}"
            )
        self._ffi = ffi
        self._library = library

    def scan_file(self, path: Path, min_ascii_string_length: int = 4) -> NativeScanResult:
        ffi = self._ffi
        library = self._library
        options = ffi.new(
            "tw_scan_options *",
            {
                "abi_version": TW_ABI_VERSION,
                "min_ascii_string_length": min_ascii_string_length,
                "flags": 0,
            },
        )
        output = ffi.new("tw_scan_result **")
        status = library.tw_scan_file(os.fsencode(path), options, output)
        if status != 0:
            message = ffi.string(library.tw_last_error()).decode("utf-8", errors="replace")
            raise OSError(message or f"native scan failed with status {status}")
        result = output[0]
        if result == ffi.NULL:
            raise RuntimeError("native scan returned no result")
        try:
            sha256 = ffi.string(library.tw_scan_result_sha256(result)).decode("ascii")
            return NativeScanResult(
                int(library.tw_scan_result_file_size(result)),
                sha256,
                float(library.tw_scan_result_entropy(result)),
                int(library.tw_scan_result_ascii_string_count(result)),
            )
        finally:
            library.tw_scan_result_free(result)

    def analyze_pe(self, path: Path) -> NativePeResult:
        ffi = self._ffi
        library = self._library
        output = ffi.new("tw_pe_result **")
        status = library.tw_pe_analyze_file(os.fsencode(path), output)
        if status != 0:
            message = ffi.string(library.tw_last_error()).decode("utf-8", errors="replace")
            raise OSError(message or f"native PE analysis failed with status {status}")
        result = output[0]
        if result == ffi.NULL:
            raise RuntimeError("native PE analysis returned no result")
        try:
            sections = []
            for index in range(int(library.tw_pe_result_section_count(result))):
                name = ffi.string(library.tw_pe_result_section_name(result, index)).decode(
                    "ascii", errors="replace"
                )
                sections.append(
                    NativePeSection(
                        name=name,
                        virtual_address=int(
                            library.tw_pe_result_section_virtual_address(result, index)
                        ),
                        virtual_size=int(library.tw_pe_result_section_virtual_size(result, index)),
                        raw_offset=int(library.tw_pe_result_section_raw_offset(result, index)),
                        raw_size=int(library.tw_pe_result_section_raw_size(result, index)),
                        characteristics=int(
                            library.tw_pe_result_section_characteristics(result, index)
                        ),
                        entropy=float(library.tw_pe_result_section_entropy(result, index)),
                        is_truncated=bool(
                            library.tw_pe_result_section_is_truncated(result, index)
                        ),
                    )
                )
            return NativePeResult(
                file_size=int(library.tw_pe_result_file_size(result)),
                machine=int(library.tw_pe_result_machine(result)),
                optional_magic=int(library.tw_pe_result_optional_magic(result)),
                characteristics=int(library.tw_pe_result_characteristics(result)),
                coff_timestamp=int(library.tw_pe_result_coff_timestamp(result)),
                image_base=int(library.tw_pe_result_image_base(result)),
                entry_point_rva=int(library.tw_pe_result_entry_point_rva(result)),
                section_alignment=int(library.tw_pe_result_section_alignment(result)),
                file_alignment=int(library.tw_pe_result_file_alignment(result)),
                size_of_image=int(library.tw_pe_result_size_of_image(result)),
                size_of_headers=int(library.tw_pe_result_size_of_headers(result)),
                subsystem=int(library.tw_pe_result_subsystem(result)),
                dll_characteristics=int(library.tw_pe_result_dll_characteristics(result)),
                warning_flags=int(library.tw_pe_result_warning_flags(result)),
                overlay_offset=int(library.tw_pe_result_overlay_offset(result)),
                overlay_size=int(library.tw_pe_result_overlay_size(result)),
                sections=tuple(sections),
            )
        finally:
            library.tw_pe_result_free(result)


def get_scanner(*, require_native: bool = False) -> Scanner:
    errors: list[str] = []
    for candidate in _native_library_candidates():
        if not candidate.is_file():
            continue
        try:
            return CffiScanner(candidate)
        except Exception as exc:  # the fallback must survive a broken optional DLL
            errors.append(f"{candidate}: {exc}")
    if require_native:
        detail = "; ".join(errors) if errors else "native library was not found"
        raise RuntimeError(f"TWILIGHT native scanner unavailable: {detail}")
    return PythonScanner()


def _native_library_candidates() -> list[Path]:
    explicit = os.getenv("TWILIGHT_NATIVE_LIBRARY")
    name = {
        "Windows": "twilight_native.dll",
        "Darwin": "libtwilight_native.dylib",
    }.get(platform.system(), "libtwilight_native.so")
    repo_root = Path(__file__).resolve().parents[2]
    candidates = [
        Path(explicit) if explicit else None,
        Path(__file__).resolve().parent / name,
        repo_root / "build" / "bin" / name,
        repo_root / "build" / "bin" / "Release" / name,
        repo_root / "build" / "native" / "twilight_native" / name,
    ]
    return [candidate for candidate in candidates if candidate is not None]
