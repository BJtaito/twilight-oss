import struct
import tempfile
import unittest
from pathlib import Path

from twilight.classifier import classify_file


class ClassifierTests(unittest.TestCase):
    def test_identifies_minimal_pe64(self):
        data = bytearray(512)
        data[:2] = b"MZ"
        struct.pack_into("<I", data, 0x3C, 0x80)
        data[0x80:0x84] = b"PE\x00\x00"
        struct.pack_into("<HHI", data, 0x84, 0x8664, 3, 0)
        struct.pack_into("<H", data, 0x80 + 22, 0x0002)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.exe"
            path.write_bytes(data)
            result = classify_file(path)
        self.assertEqual(result.kind, "pe-executable")
        self.assertEqual(result.architecture, "x86-64")
        self.assertEqual(result.details["section_count"], 3)

    def test_identifies_elf64(self):
        data = bytearray(64)
        data[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<H", data, 18, 0x003E)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "pwn"
            path.write_bytes(data)
            result = classify_file(path)
        self.assertEqual(result.kind, "elf")
        self.assertEqual(result.architecture, "x86-64")

    def test_identifies_pcap_and_pcapng(self):
        with tempfile.TemporaryDirectory() as directory:
            pcap = Path(directory) / "traffic.pcap"
            pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\0" * 20)
            pcapng = Path(directory) / "traffic.pcapng"
            pcapng.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\0" * 24)
            self.assertEqual(classify_file(pcap).kind, "pcap")
            self.assertEqual(classify_file(pcapng).kind, "pcapng")


if __name__ == "__main__":
    unittest.main()
