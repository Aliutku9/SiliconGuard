"""Regression checks for the fixed Icarus trace parser."""

import unittest

from oracle.public_demo import parse_trace


class PublicTrace(unittest.TestCase):
    def test_parse_empty_full_and_word(self):
        trace = b"0 1 1 0 0000\n0 2 0 1 8001\n"
        self.assertEqual(parse_trace(trace, 2), [(1, 0, 0), (0, 1, 0x8001)])

    def test_reject_nonbinary_and_unknown_outputs(self):
        for trace in (b"0 1 x 0 0000\n", b"0 1 1 2 0000\n", b"0 1 1 0 z000\n"):
            with self.subTest(trace=trace), self.assertRaises(ValueError):
                parse_trace(trace, 1)

    def test_reject_wrong_sample_order_and_length(self):
        for trace in (b"1 1 1 0 0000\n", b"0 2 1 0 0000\n", b"0 1 1 0 0000"):
            with self.subTest(trace=trace), self.assertRaises(ValueError):
                parse_trace(trace, 1)
