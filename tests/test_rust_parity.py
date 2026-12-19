"""Runs every parity row file under tests/support/data/parity: one test class per file, one test per
row, each comparing main's `saw` with the Rust build's on twin sandboxes built from the row."""
import unittest

from tests.support.parity.cases import parity_cases

globals().update(parity_cases(__name__))

if __name__ == "__main__":
    unittest.main()
