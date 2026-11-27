import hashlib
import struct
import tempfile
import unittest
from pathlib import Path

from twilight.pe_imports import (
    Imphash,
    compute_imphash,
    parse_pe_imports,
)

_SECTION_VA = 0x1000
_RAW_OFFSET = 0x200


def _build_pe_with_imports(imports, *, bits: int = 32) -> bytes:
    """Build a minimal PE whose import table lists the given imports.

    ``imports`` is a list of ``(dll_name, [symbol, ...])`` where a symbol is a
    function name (str) or an ordinal (int).
    """

    is64 = bits == 64
    magic = 0x20B if is64 else 0x10B
    thunk_format = "<Q" if is64 else "<I"
    thunk_size = 8 if is64 else 4
    ordinal_flag = 0x8000000000000000 if is64 else 0x80000000

    content = bytearray()

    def alloc(blob: bytes) -> int:
        offset = len(content)
        content.extend(blob)
        if len(content) % 2:
            content.append(0)
        return offset

    def rva(offset: int) -> int:
        return _SECTION_VA + offset

    descriptor_count = len(imports) + 1
    descriptor_offset = len(content)
    content.extend(b"\x00" * (descriptor_count * 20))

    descriptors = []
    for dll_name, symbols in imports:
        thunks = []
        for symbol in symbols:
            if isinstance(symbol, int):
                thunks.append(ordinal_flag | symbol)
            else:
                name_offset = alloc(struct.pack("<H", 0) + symbol.encode() + b"\x00")
                thunks.append(rva(name_offset))
        ilt_offset = len(content)
        for thunk in thunks:
            content.extend(struct.pack(thunk_format, thunk))
        content.extend(struct.pack(thunk_format, 0))
        name_offset = alloc(dll_name.encode() + b"\x00")
        descriptors.append((ilt_offset, name_offset))

    for index, (ilt_offset, name_offset) in enumerate(descriptors):
        struct.pack_into(
            "<IIIII", content, descriptor_offset + index * 20,
            rva(ilt_offset), 0, 0, rva(name_offset), rva(ilt_offset),
        )

    optional_size = 0xF0
    data = bytearray(_RAW_OFFSET + len(content))
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into(
        "<HHIIIHH", data, 0x84, 0x8664 if is64 else 0x14C, 1, 0, 0, 0, optional_size, 0x22
    )
    optional = 0x98
    struct.pack_into("<H", data, optional, magic)
    if is64:
        struct.pack_into("<I", data, optional + 108, 16)
        data_directory = optional + 112
    else:
        struct.pack_into("<I", data, optional + 92, 16)
        data_directory = optional + 96
    struct.pack_into("<II", data, data_directory + 8, _SECTION_VA, len(content))
    section = optional + optional_size
    data[section:section + 8] = b".idata\x00\x00"
    struct.pack_into("<IIII", data, section + 8, len(content), _SECTION_VA, len(content), _RAW_OFFSET)
    struct.pack_into("<I", data, section + 36, 0x40000040)
    data[_RAW_OFFSET:_RAW_OFFSET + len(content)] = content
    return bytes(data)


def _imphash_of(imports, *, bits: int = 32) -> Imphash:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "sample.exe"
        path.write_bytes(_build_pe_with_imports(imports, bits=bits))
        return compute_imphash(parse_pe_imports(path))


class PeImphashTests(unittest.TestCase):
    def test_named_imports_match_the_pefile_token_rule(self):
        for bits in (32, 64):
            with self.subTest(bits=bits):
                result = _imphash_of(
                    [("KERNEL32.dll", ["LoadLibraryA", "GetProcAddress"])], bits=bits
                )
                expected = hashlib.md5(
                    b"kernel32.loadlibrarya,kernel32.getprocaddress"
                ).hexdigest()
                self.assertEqual(result.md5, expected)
                self.assertIsNone(result.reason)

    def test_ordinal_imports_resolve_through_the_pefile_table(self):
        # ws2_32 ordinal 115 is WSAStartup in pefile's ordinal-name table.
        result = _imphash_of([("ws2_32.dll", [115])])
        expected = hashlib.md5(b"ws2_32.wsastartup").hexdigest()
        self.assertEqual(result.md5, expected)

    def test_unknown_ordinal_falls_back_to_ord_decimal(self):
        result = _imphash_of([("custom.dll", [4242])])
        expected = hashlib.md5(b"custom.ord4242").hexdigest()
        self.assertEqual(result.md5, expected)

    def test_imphash_is_order_sensitive_across_dlls(self):
        first = _imphash_of(
            [("a.dll", ["one"]), ("b.dll", ["two"])]
        )
        second = _imphash_of(
            [("b.dll", ["two"]), ("a.dll", ["one"])]
        )
        self.assertIsNotNone(first.md5)
        self.assertNotEqual(first.md5, second.md5)

    def test_absent_imports_are_withheld_not_hashed(self):
        result = compute_imphash(())
        self.assertIsNone(result.md5)
        self.assertIn("absent", result.reason)


if __name__ == "__main__":
    unittest.main()
