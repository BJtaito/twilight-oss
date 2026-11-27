import csv
import io
import json
import unittest
from decimal import Decimal

from hypothesis import example, given, settings, strategies as st

from twilight.document_input_tests import _json_bytes, _parse_csv, _parse_json


_CHECKS = settings(max_examples=100, derandomize=True, database=None, deadline=None)
_TEXT = st.text(alphabet=st.characters(exclude_categories=("Cc", "Cs")), max_size=16)
_CELL = st.one_of(_TEXT, st.sampled_from(("", "한글", "a,b", 'a"b', "a\r\nb", "a\nb", "\ufeff")))


@st.composite
def _rectangular_table(draw):
    width = draw(st.integers(min_value=1, max_value=5))
    row = st.lists(_CELL, min_size=width, max_size=width)
    return draw(st.lists(row, min_size=1, max_size=5))


class DocumentPropertiesTests(unittest.TestCase):
    @_CHECKS
    @given(st.decimals(min_value=Decimal("-10000"), max_value=Decimal("10000"), places=26))
    @example(Decimal("0.12345678901234567890123456"))
    def test_json_preserves_fractional_values(self, value):
        sample = f'{{"value":{value}}}'.encode("utf-8")
        for indent in (None, 2):
            restored = _json_bytes(_parse_json(sample), indent=indent)
            # Check with the standard library in exact decimal mode, independently
            # of the JSON codec under test.
            self.assertEqual(json.loads(restored, parse_float=Decimal)["value"], value)

    @_CHECKS
    @given(_rectangular_table(), st.sampled_from(("\n", "\r\n")), st.booleans())
    def test_csv_preserves_quoted_cells_at_either_line_ending(self, rows, newline, bom):
        output = io.StringIO(newline="")
        csv.writer(output, lineterminator=newline, quoting=csv.QUOTE_ALL).writerows(rows)
        encoding = "utf-8-sig" if bom else "utf-8"
        self.assertEqual(_parse_csv(output.getvalue().encode(encoding)), rows)
