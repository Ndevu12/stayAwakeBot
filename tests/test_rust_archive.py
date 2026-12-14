"""saw-utils reads a ZIP archive as main's advisory database update reads it with `zipfile`: the same
names in the same order and the same bytes for each, on plain and ZIP64 archives, and it refuses
every corrupted archive `zipfile` refuses."""
import random
import unittest
import zipfile

from tests.support.rust_probe import ProbeCase

MUTATION_SEED = 20261214
FLIPS_PER_ARCHIVE = 300
TRUNCATIONS_PER_ARCHIVE = 40
# The refusals the Rust may give where zipfile reads on: disk numbers and entry counts zipfile does
# not read, a recorded size larger than the data, and a deflate stream that never ends. The Rust
# also refuses a local header whose compression method differs from the central directory's. The
# newest Python refuses it too. Older Python versions read that entry on.
STRICTER_THAN_ZIPFILE = {"SpansDisks", "CorruptDirectory", "SizeMismatch", "CorruptDeflate", "MethodMismatch"}


def zipfile_answer(path) -> dict:
    """Read an archive the way main's update does: list the names, then read each one."""
    try:
        with zipfile.ZipFile(path) as archive:
            return {"entries": [[name, archive.read(name).hex()] for name in archive.namelist()]}
    except Exception as error:  # every exception zipfile raises refuses the archive
        return {"error": type(error).__name__}


def write_mixed(path, *, force_zip64=False, comment=b""):
    """Write stored and deflated members, empty ones and non-ASCII names."""
    members = [("advisories/GHSA-aaaa.json", b'{"id": "GHSA-aaaa"}', zipfile.ZIP_DEFLATED),
               ("advisories/MAL-2026-1.json", b'{"id": "MAL-2026-1"}' * 50, zipfile.ZIP_STORED),
               ("empty-stored.json", b"", zipfile.ZIP_STORED),
               ("empty-deflated.json", b"", zipfile.ZIP_DEFLATED),
               ("café/日本.json", "{\"name\": \"é\"}".encode(), zipfile.ZIP_DEFLATED),
               ("large.json", bytes(range(256)) * 400, zipfile.ZIP_DEFLATED)]
    with zipfile.ZipFile(path, "w") as archive:
        for name, data, method in members:
            info = zipfile.ZipInfo(name)
            info.compress_type = method
            with archive.open(info, "w", force_zip64=force_zip64) as member:
                member.write(data)
        archive.comment = comment


def write_many(path, count):
    """Write more members than a plain end record can count."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for number in range(count):
            archive.writestr(f"records/OSV-{number:06d}.json", f'{{"n": {number}}}')


class ArchiveParity(ProbeCase):
    package = "saw-utils"
    example = "archive_probe"

    def compare(self, paths):
        """Assert the Rust gives zipfile's entries wherever zipfile reads the archive, and refuses it
        wherever zipfile raises. Returns the paths only the Rust refuses."""
        rust = self.probe([{"path": str(path)} for path in paths])
        refused_by_rust_alone = []
        for path, answer in zip(paths, rust):
            expected = zipfile_answer(path)
            with self.subTest(path=path.name):
                if "error" in expected:
                    self.assertIn("error", answer, f"zipfile refuses with {expected['error']}")
                elif "error" in answer:
                    refused_by_rust_alone.append((path.name, answer["error"]))
                else:
                    self.assertEqual(answer, expected)
        return refused_by_rust_alone

    def test_well_formed_archives_read_as_zipfile_reads_them(self):
        paths = [self.work / name for name in ("plain.zip", "zip64-fields.zip", "commented.zip", "many.zip", "empty.zip")]
        write_mixed(paths[0])
        write_mixed(paths[1], force_zip64=True)
        write_mixed(paths[2], comment=b"exported records")
        write_many(paths[3], 0x10000 + 7)
        zipfile.ZipFile(paths[4], "w").close()
        self.assertEqual(self.compare(paths), [])
        self.assertEqual(len(zipfile_answer(paths[3])["entries"]), 0x10000 + 7)

    def test_corrupted_archives_zipfile_refuses_are_refused(self):
        bases = [self.work / "plain.zip", self.work / "zip64-fields.zip"]
        write_mixed(bases[0])
        write_mixed(bases[1], force_zip64=True)
        chooser = random.Random(MUTATION_SEED)
        mutated = []
        for base in bases:
            original = base.read_bytes()
            for number in range(FLIPS_PER_ARCHIVE):
                changed = bytearray(original)
                changed[chooser.randrange(len(changed))] ^= 1 << chooser.randrange(8)
                mutated.append((f"{base.stem}-flip-{number}.zip", bytes(changed)))
            for number in range(TRUNCATIONS_PER_ARCHIVE):
                mutated.append((f"{base.stem}-cut-{number}.zip", original[:chooser.randrange(len(original))]))
        paths = []
        for name, data in mutated:
            path = self.work / name
            path.write_bytes(data)
            paths.append(path)
        self.assertLessEqual({refusal for _, refusal in self.compare(paths)}, STRICTER_THAN_ZIPFILE)


if __name__ == "__main__":
    unittest.main()
