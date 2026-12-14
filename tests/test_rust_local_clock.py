"""saw-platform reads the clock and the local offset from UTC as main reads them, and saw-utils writes a
moment as main's `datetime.now(timezone.utc).astimezone().isoformat()` writes it."""
import json
import os
import shutil
import subprocess
import sys
import time
import unittest
from datetime import datetime, timedelta, timezone

from tests.support.rust_probe import ProbeCase

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_ZONES = ("UTC", "Asia/Kolkata", "America/St_Johns", "Australia/Lord_Howe", "Pacific/Chatham", "Europe/Dublin",
          "America/Los_Angeles")


def _mains_text(utc: int, offset: int) -> str:
    """Write a moment as main writes it. Takes microseconds from 1970 UTC and the offset in seconds."""
    return (_EPOCH + timedelta(microseconds=utc)).astimezone(timezone(timedelta(seconds=offset))).isoformat()


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class TheClockReadsAsMainReadsIt(ProbeCase):

    package = "saw-platform"
    example = "clock_probe"

    def test_a_moment_is_written_as_main_writes_it(self):
        moments = [(0, 0), (1, 0), (999_999, 3600), (1_000_000, -12_600), (-1, 0), (-86_400_000_001, 19_800),
                   (1_765_700_000_123_456, 45_900), (1_765_700_000_000_000, -1_521), (951_782_400_000_000, 37_800),
                   (-62_135_596_800_000_000, 0), (253_402_300_799_999_999, 0), (4_107_542_400_000_000, -36_000),
                   (1_709_164_800_000_000, 50_399)]
        answers = self.probe([{"utc": utc, "offset": offset} for utc, offset in moments])
        self.assertEqual([answer["text"] for answer in answers], [_mains_text(*moment) for moment in moments])

    @unittest.skipUnless(os.name == "posix", "the TZ variable names a zone on Unix only")
    def test_now_and_its_local_offset_are_read_as_main_reads_them_in_every_zone(self):
        for zone in _ZONES:
            with self.subTest(zone=zone):
                env = {**os.environ, "TZ": zone}
                before = time.time_ns() // 1000
                line = subprocess.run([str(self.tool)], input=json.dumps({"now": True}), capture_output=True,
                                      text=True, check=True, env=env).stdout
                answer = json.loads(line)
                mains_offset = subprocess.run(
                    [sys.executable, "-c", "from datetime import datetime;"
                     "print(int(datetime.now().astimezone().utcoffset().total_seconds()))"],
                    capture_output=True, text=True, check=True, env=env).stdout.strip()
                self.assertEqual(answer["offset"], int(mains_offset))
                self.assertLess(abs(answer["utc"] - before), 5_000_000)
                self.assertEqual(answer["text"], _mains_text(answer["utc"], answer["offset"]))


if __name__ == "__main__":
    unittest.main()
