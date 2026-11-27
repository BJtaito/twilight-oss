from __future__ import annotations

import json
import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from hashlib import sha256
from itertools import islice
from pathlib import Path

from twilight.local_file import read_local_file

MAX_LAYOUT_BYTES = 32 * 1024 * 1024
DEFAULT_ISOLATED_TIMEOUT_SECONDS = 60
# A full layout is at most a few hundred rows; anything larger is not ours.
_MAX_CHILD_OUTPUT_BYTES = 4 * 1024 * 1024
MAX_LAYOUT_ENTRIES = 128
MAX_MACHO_SLICES = 16
_THIN_MACHO = {b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"}
_FAT_MACHO = {
    b"\xca\xfe\xba\xbe": "big", b"\xbe\xba\xfe\xca": "little",
    b"\xca\xfe\xba\xbf": "big", b"\xbf\xba\xfe\xca": "little",
}


class BinaryLayoutError(ValueError):
    """The selected binary could not be read as an ELF or Mach-O layout."""


@dataclass(frozen=True, slots=True)
class LayoutEntry:
    name: str
    kind: str
    offset: int
    address: int
    declared_size: int


@dataclass(frozen=True, slots=True)
class LayoutSlice:
    architecture: str
    bits: int
    file_kind: str
    section_count: int
    segment_count: int
    sections: tuple[LayoutEntry, ...]
    segments: tuple[LayoutEntry, ...]


@dataclass(frozen=True, slots=True)
class BinaryLayout:
    file_name: str
    file_sha256: str
    format: str
    slices: tuple[LayoutSlice, ...]

    def to_dict(self) -> dict[str, object]:
        return {"schema_version": 1, **asdict(self)}

    @classmethod
    def from_dict(cls, document: object) -> BinaryLayout:
        """Rebuild a layout from ``to_dict`` output, e.g. a child process's JSON."""

        try:
            if not isinstance(document, dict) or document.get("schema_version") != 1:
                raise ValueError("unsupported layout document")
            slices = document["slices"]
            if not isinstance(slices, list) or not 1 <= len(slices) <= MAX_MACHO_SLICES:
                raise ValueError("invalid slice list")
            return cls(
                _label(str(document["file_name"])),
                str(document["file_sha256"]),
                str(document["format"]),
                tuple(_slice_from_dict(item) for item in slices),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise BinaryLayoutError("The layout process returned an invalid result.") from exc

    def display_text(self) -> str:
        lines = [f"{self.format}: {self.file_name}", f"SHA-256: {self.file_sha256}"]
        for image in self.slices:
            lines.append(f"\n{image.architecture} · {image.bits}-bit · {image.file_kind}")
            for label, rows, total in (
                ("섹션", image.sections, image.section_count),
                ("세그먼트", image.segments, image.segment_count),
            ):
                lines.append(f"{label}: {len(rows)}/{total}")
                lines.extend(
                    f"  {row.name} [{row.kind}]  offset={row.offset:#x}  "
                    f"address={row.address:#x}  size={row.declared_size:#x}"
                    for row in rows
                )
        return "\n".join(lines)


def inspect_binary_layout(path: Path) -> BinaryLayout:
    """Read structure from bytes only; the file is never loaded as a program.

    LIEF is native code and runs in this process. Callers that must survive a
    parser crash on a hostile file, such as the GUI, use
    ``inspect_binary_layout_isolated`` instead.
    """

    raw = read_local_file(path, MAX_LAYOUT_BYTES, "Binary layout input")
    format_name = _detect_format(raw)
    try:
        import lief
    except ImportError as exc:
        raise BinaryLayoutError("LIEF is not available. Install the pinned lief==1.0.0 package.") from exc
    return _parse_with_lief(lief, raw, format_name, path.name)


def inspect_binary_layout_isolated(
    path: Path,
    *,
    timeout_seconds: int = DEFAULT_ISOLATED_TIMEOUT_SECONDS,
    command: Sequence[str] | None = None,
) -> BinaryLayout:
    """Parse in a child process so a LIEF crash or hang cannot take down the caller.

    The parent reads and checks the file once; the child parses a private copy
    of exactly those bytes, so the reported hash always matches what was parsed.
    """

    raw = read_local_file(path, MAX_LAYOUT_BYTES, "Binary layout input")
    _detect_format(raw)  # reject non-ELF/Mach-O input without starting a process
    if command is None:
        from twilight.ctf_solver import solver_runner_command

        try:
            command = solver_runner_command()
        except RuntimeError as exc:
            raise BinaryLayoutError("The packaged TwilightCLI was not found.") from exc
    with tempfile.TemporaryDirectory(prefix="twilight-layout-") as directory:
        copy = Path(directory) / "input.bin"
        copy.write_bytes(raw)
        try:
            completed = subprocess.run(
                [*command, "binary-layout", str(copy), "--json"],
                cwd=directory,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout_seconds,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except subprocess.TimeoutExpired as exc:
            raise BinaryLayoutError(
                f"The layout process exceeded the {timeout_seconds} second limit and was stopped."
            ) from exc
        except OSError as exc:
            raise BinaryLayoutError(f"The layout process could not start: {exc}") from exc
    if completed.returncode != 0:
        message = _child_error(completed.stderr)
        if message:
            raise BinaryLayoutError(message)
        raise BinaryLayoutError(
            f"The layout process ended abnormally (exit code {completed.returncode}); "
            "the file may have crashed the LIEF parser."
        )
    if len(completed.stdout) > _MAX_CHILD_OUTPUT_BYTES:
        raise BinaryLayoutError("The layout process returned an oversized result.")
    try:
        document = json.loads(completed.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BinaryLayoutError("The layout process returned an invalid result.") from exc
    layout = BinaryLayout.from_dict(document)
    # The child only saw a temporary copy; report the caller's file.
    return BinaryLayout(_label(path.name), sha256(raw).hexdigest(), layout.format, layout.slices)


def _child_error(stderr: bytes) -> str:
    """The child's own one-line ``TWILIGHT error:`` message, if it printed one."""

    prefix = "TWILIGHT error: "
    for line in stderr.decode("utf-8", errors="replace").splitlines():
        if line.startswith(prefix):
            return _label(line[len(prefix):].strip())
    return ""


def _detect_format(raw: bytes) -> str:
    magic = raw[:4]
    if magic == b"\x7fELF":
        if len(raw) < 16 or raw[4] not in (1, 2) or len(raw) < (52 if raw[4] == 1 else 64):
            raise BinaryLayoutError("Incomplete ELF header.")
        format_name = "ELF"
    elif magic in _THIN_MACHO or magic in _FAT_MACHO:
        if magic in _FAT_MACHO:
            count = int.from_bytes(raw[4:8], _FAT_MACHO[magic])
            if len(raw) < 8 or not 1 <= count <= MAX_MACHO_SLICES:
                raise BinaryLayoutError("Invalid or unsupported Mach-O slice count.")
        elif len(raw) < 28:
            raise BinaryLayoutError("Incomplete Mach-O header.")
        format_name = "Mach-O"
    else:
        raise BinaryLayoutError("Select an ELF or Mach-O file.")
    return format_name


def _parse_with_lief(lief, raw: bytes, format_name: str, file_name: str) -> BinaryLayout:
    try:
        if format_name == "ELF":
            config = lief.ELF.ParserConfig()
            config.parse_dyn_symbols = False
            config.parse_symtab_symbols = False
            config.parse_symbol_versions = False
            config.parse_relocations = False
            config.parse_notes = False
            config.parse_overlay = False
            image = lief.ELF.parse(raw, config)
            if image is None:
                raise BinaryLayoutError("LIEF could not parse the ELF structure.")
            slices = (_layout_slice(image, macho=False),)
        else:
            images = lief.MachO.parse(raw, lief.MachO.ParserConfig.quick)
            if images is None or not 1 <= len(images) <= MAX_MACHO_SLICES:
                raise BinaryLayoutError("LIEF could not parse the Mach-O structure.")
            slices = tuple(_layout_slice(image, macho=True) for image in images)
    except BinaryLayoutError:
        raise
    except (RuntimeError, TypeError, ValueError, OverflowError) as exc:
        raise BinaryLayoutError(f"LIEF rejected the {format_name} structure.") from exc
    return BinaryLayout(_label(file_name), sha256(raw).hexdigest(), format_name, slices)


def _slice_from_dict(item: dict) -> LayoutSlice:
    def entries(rows: object) -> tuple[LayoutEntry, ...]:
        if not isinstance(rows, list) or len(rows) > MAX_LAYOUT_ENTRIES:
            raise ValueError("invalid entry list")
        return tuple(
            LayoutEntry(
                _label(str(row["name"])), _label(str(row["kind"])),
                _integer(row["offset"]), _integer(row["address"]), _integer(row["declared_size"]),
            )
            for row in rows
        )

    return LayoutSlice(
        _label(str(item["architecture"])),
        _integer(item["bits"]),
        _label(str(item["file_kind"])),
        _integer(item["section_count"]),
        _integer(item["segment_count"]),
        entries(item["sections"]),
        entries(item["segments"]),
    )


def _integer(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("expected a non-negative integer")
    return value


def _layout_slice(image, *, macho: bool) -> LayoutSlice:
    header = image.header
    sections = image.sections
    segments = image.segments
    return LayoutSlice(
        architecture=(header.cpu_type if macho else header.machine_type).name,
        bits=(64 if (header.is_64bit if macho else header.identity_class.name == "ELF64") else 32),
        file_kind=header.file_type.name,
        section_count=len(sections),
        segment_count=len(segments),
        sections=tuple(
            LayoutEntry(_label(row.name), row.type.name, row.offset, row.virtual_address, row.size)
            for row in islice(sections, MAX_LAYOUT_ENTRIES)
        ),
        segments=tuple(
            LayoutEntry(
                _label(row.name) if macho else row.type.name,
                row.command.name if macho else row.type.name,
                row.file_offset,
                row.virtual_address,
                row.file_size if macho else row.physical_size,
            )
            for row in islice(segments, MAX_LAYOUT_ENTRIES)
        ),
    )


def _label(value: str) -> str:
    return "".join(char if char.isprintable() else " " for char in value[:180]) or "—"
