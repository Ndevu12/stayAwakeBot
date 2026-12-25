"""A live board's frames compare alike however its targets' starts fell between its ticks."""
import unittest
from pathlib import Path

from tests.support.parity.normalise import Normaliser

FIRST, SECOND = "  * one…", "  * two…"


def header(running: int) -> str:
    return f"\x1b[1;36m* Fixing 2 repos — 0 done · {running} running\x1b[0m"


class BoardFramesCompareAlike(unittest.TestCase):

    def setUp(self):
        self.board = Normaliser(Path("/nowhere"), ("board_ticks",))
        both_running = "\r\n".join((header(2), FIRST, SECOND)) + "\r\x1b[2A\x1b[Jdone"
        self.at_once = header(0) + "\r\x1b[J" + both_running
        self.one_by_one = "\r\n".join((header(1), FIRST)) + "\r\x1b[1A\x1b[J" + both_running

    def test_targets_starting_at_once_or_one_by_one_read_the_same(self):
        self.assertEqual(self.board(self.at_once), self.board(self.one_by_one))

    def test_targets_listed_in_the_order_their_workers_started_read_the_same(self):
        self.assertEqual(self.board(self.at_once), self.board(self.at_once.replace("\r\n".join((FIRST, SECOND)), "\r\n".join((SECOND, FIRST)))))

    def test_the_frame_with_every_target_running_is_kept(self):
        for text in (self.at_once, self.one_by_one):
            self.assertIn("0 done · 2 running", self.board(text))
            self.assertIn(SECOND, self.board(text))


if __name__ == "__main__":
    unittest.main()
