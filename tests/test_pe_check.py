import hashlib
import io
import json
import struct
import tempfile
import unittest
from contextlib import redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from twilight.cli import main
from twilight.local_file import LocalFileError
from twilight.pe_check import check_pe_file, check_pe_snapshot
from twilight.pe_input_tests import _data_image, run_pe_input_tests
from twilight.pe_metadata import read_pe_headers


class PeCheckTests(unittest.TestCase):
    def test_cli_compares_the_exact_file_and_reports_64_bit_fields(self):
        payload = _data_image(pe32_plus=True)
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "headers.exe"
            target.write_bytes(payload)
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(main(["pe-check", str(target), "--json"]), 0)
            self.assertEqual(target.read_bytes(), payload)
        report = json.loads(output.getvalue())
        self.assertEqual(report["status"], "agree")
        self.assertEqual(report["file_name"], "headers.exe")
        self.assertEqual(report["file_sha256"], hashlib.sha256(payload).hexdigest())
        fields = {row["field"]: (row["twilight"], row["pefile"]) for row in report["fields"]}
        self.assertEqual(fields["machine"], (0x8664, 0x8664))
        self.assertEqual(fields["image_base"], (0x140000000, 0x140000000))
        self.assertEqual(fields["entry_point_rva"], (0, 0))
        self.assertEqual(fields["section[0].name"], (".rdata", ".rdata"))

    def test_section_order_is_based_on_header_location(self):
        payload = bytearray(_data_image(pe32_plus=False))
        payload.extend(b"\0" * 512)
        first = 0x80 + 24 + 0xE0
        struct.pack_into("<H", payload, 0x80 + 6, 2)
        struct.pack_into("<I", payload, first + 12, 0x2000)
        struct.pack_into(
            "<8sIIIIIIHHI", payload, first + 40,
            b".data", 1, 0x1000, 512, 1024, 0, 0, 0, 0, 0x40000040,
        )
        result = check_pe_snapshot(bytes(payload), file_name="sections")
        self.assertEqual(result.status, "agree")
        fields = {row.field: row for row in result.fields}
        self.assertEqual(fields["section[0].virtual_address"].pefile, 0x2000)
        self.assertEqual(fields["section[1].virtual_address"].pefile, 0x1000)

    def test_disagreement_keeps_the_two_values(self):
        data = _data_image(pe32_plus=False)
        fields = read_pe_headers(data)
        with patch("twilight.pe_check.read_pe_headers", return_value=replace(fields, image_base=0x500000)):
            result = check_pe_snapshot(data, file_name="fields")
        self.assertEqual(result.status, "different")
        differences = [(row.field, row.twilight, row.pefile) for row in result.fields if row.different]
        self.assertEqual(differences, [("image_base", 0x500000, 0x400000)])

    def test_a_partial_section_table_does_not_count_as_agreement(self):
        payload = bytearray(_data_image(pe32_plus=False))
        table = 0x80 + 24 + 0xE0
        payload[table:table + 40] = b"\0" * 40
        result = check_pe_snapshot(bytes(payload), file_name="missing section")
        self.assertEqual(result.status, "incomplete")
        self.assertEqual(result.pefile.status, "partial")
        rows = {row.field: row for row in result.fields}
        self.assertTrue(rows["parsed_sections"].different)
        self.assertIsNone(rows["section[0].name"].pefile)

    def test_non_pe_is_reported_as_rejected_with_a_nonzero_exit(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "text.txt"
            target.write_bytes(b"plain text")
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(main(["pe-check", str(target), "--json"]), 2)
        report = json.loads(output.getvalue())
        self.assertEqual(report["status"], "rejected")
        self.assertEqual(report["fields"], [])

    def test_excessive_size_is_rejected_without_parsing(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "headers.exe"
            path.write_bytes(_data_image(pe32_plus=False))
            with patch("twilight.pe_check.MAX_PE_CHECK_BYTES", 32), patch(
                "twilight.pe_check.check_pe_snapshot",
            ) as parser:
                with self.assertRaisesRegex(LocalFileError, "32-byte limit"):
                    check_pe_file(path)
                parser.assert_not_called()

    def test_built_in_tests_cover_good_and_truncated_inputs(self):
        cases = run_pe_input_tests()
        self.assertEqual({case.expected for case in cases}, {"accepted", "rejected"})
        self.assertTrue(all(case.passed for case in cases), cases)


if __name__ == "__main__":
    unittest.main()
