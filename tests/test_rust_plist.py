"""saw-utils reads XML and binary property lists as `plistlib` reads them: the same values, the same refusals."""
import datetime
import plistlib
import shutil
import struct
import unittest

from tests.support.rust_probe import ProbeCase

HEAD = '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" ' \
       '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0">\n'


def plist(body: str) -> str:
    return HEAD + body + "\n</plist>\n"


CASES = [
    plist("<dict><key>Label</key><string>com.example.agent</string><key>ProgramArguments</key><array>"
          "<string>/bin/sh</string><string>-c</string><string>echo &amp; &lt;x&gt;</string></array>"
          "<key>RunAtLoad</key><true/><key>KeepAlive</key><false/></dict>"),
    plist("<dict><key>a</key><integer>0x1F</integer><key>b</key><integer> -12 </integer><key>c</key>"
          "<real>1.5e3</real><key>d</key><data>aGVs\nbG8=</data><key>e</key><date>2024-02-29T10:20:30Z</date>"
          "<key>a</key><string>later</string><key>f</key><dict/><key>g</key><array/></dict>"),
    plist("<array><string>a<foo>b</foo>c</string><string><![CDATA[x<y]]></string><string/>"
          "<date>2024-01-01Z</date><integer>1_000</integer></array>"),
    plist("<dict><key>k</key></dict>"),
    plist("<dict><string>no key</string></dict>"),
    plist("<array><key>k</key></array>"),
    plist("<dict><key></key></dict>"),
    plist("<array><integer>x</integer></array>"),
    plist("<array><real>nan</real><real>-inf</real></array>"),
    plist("<array><date>2023-02-29T00:00:00Z</date></array>"),
    plist("<array><date>2023Z</date></array>"),
    plist("<array><data>abc</data></array>"),
    plist("<string>top</string><string>second</string>"),
    plist(""),
    '<?xml version="1.0"?><!DOCTYPE plist [<!ENTITY e "x">]><plist><string>&e;</string></plist>',
    '<?xml version="1.0"?><!-- <!ENTITY e "x"> --><plist><string>a</string></plist>',
    '<?xml version="1.0"?><plist><!-- <!ENTITY e "x"> --><string><![CDATA[<!ENTITY e "x">]]></string></plist>',
    '<?xml version="1.0"?><!DOCTYPE plist [<!ENTITY e "x">]><plist><string>a</string></plist>',
    '<?xml version="1.0"?><!DOCTYPE plist [<!ENTITY e SYSTEM "file:///etc/passwd">]><plist><string>a</string></plist>',
    '<?xml version="1.0"?><!DOCTYPE plist [<!ENTITY % p "x">]><plist><string>a</string></plist>',
    '<?xml version="1.0"?><!DOCTYPE plist [<!-- <!ENTITY e "x"> --><!ELEMENT plist ANY>]><plist><string>a</string></plist>',
    '<?xml version="1.0"?><!DOCTYPE plist [<!ATTLIST plist v CDATA "<!ENTITY">]><plist><string>a</string></plist>',
    '<?xml version="1.0"?><!DOCTYPE plist [<!ATTLIST plist v CDATA "no entity">]><plist><string>a</string></plist>',
    plist("<string>a</plist>"),
    plist("<array><string>a</array></string>"),
    plist("<string>a</string>") + "<x/>",
    plist("<string>a</string>") + "trailing",
    plist("<string>&nope;</string>"),
    '<?xml version="1.0"?><plist><string>a&nope;b</string></plist>',
    '<?xml version="1.0" standalone="yes"?><!DOCTYPE plist SYSTEM "x.dtd"><plist><string>a&nope;b</string></plist>',
    '<?xml version="1.0"?><!-- c --><!DOCTYPE plist SYSTEM "x.dtd"><plist v="&x;"><array><string>a&nope;b&amp;&#65;</string>'
    '<string>&one;&two;</string></array></plist>',
    '<?xml version="1.0"?><!DOCTYPE a><!DOCTYPE b><plist/>',
    "",
    plist("<dict><key>a</key>"),
    "<plist><string>a</string></plist>",
    plist("<dict><key>a</key><array><string>x</string><dict><key>b</key><integer>2</integer></dict></array></dict>"),
]


def binary(objects: list[bytes], top: int = 0, offset_size: int = 1, ref_size: int = 1) -> bytes:
    """Lay out a binary property list from its objects' bytes, as `plistlib` would find them."""
    body, offsets = b"bplist00", []
    for written in objects:
        offsets.append(len(body))
        body += written
    table = len(body)
    body += b"".join(offset.to_bytes(offset_size, "big") for offset in offsets)
    return body + struct.pack(">6xBBQQQ", offset_size, ref_size, len(objects), top, table)


def dumped(value) -> bytes:
    return plistlib.dumps(value, fmt=plistlib.FMT_BINARY)


LAUNCH_AGENT = {"Label": "com.example.agent", "ProgramArguments": ["/bin/sh", "-c", "echo hi"], "RunAtLoad": True,
                "StartInterval": 300}
BINARY_CASES = [
    dumped(LAUNCH_AGENT),
    dumped([0, 1, 255, 256, 65535, 65536, 2**32 - 1, 2**32, 2**63 - 1, -1, -2**63, 2**64 - 1, -255]),
    dumped([1.5, -0.0, float("inf"), float("nan"), 1e300, True, False, b"", b"\x00bytes\xff", "", "ascii",
            "caf\u00e9 \u65e5\u672c \U0001f600"]),
    dumped([datetime.datetime(2024, 2, 29, 10, 20, 30, 123456), datetime.datetime(1970, 1, 1),
            datetime.datetime(1, 1, 1), datetime.datetime(9999, 12, 31, 23, 59, 59)]),
    dumped(datetime.datetime(9999, 12, 31, 23, 59, 59, 999999)),
    dumped({"a": [1, {"b": [[], {}]}], "c": {"d": "e"}}),
    dumped([plistlib.UID(0), plistlib.UID(255), plistlib.UID(2**64 - 1), {"u": plistlib.UID(7)}]),
    dumped({f"key{i}": list(range(i % 7)) for i in range(400)}),
    dumped(list(range(70000))),
    binary([b"\x00"]),
    binary([b"\xa2\x01\x02", b"\x0f", b"\x00"]),
    binary([b"\x22" + struct.pack(">f", 0.1)]),
    binary([b"\x33" + struct.pack(">d", 0.0000015)]),
    binary([b"\x33" + struct.pack(">d", -0.0000005)]),
    binary([b"\x33" + struct.pack(">d", 1e20)]),
    binary([b"\x33" + struct.pack(">d", float("nan"))]),
    binary([b"\x14" + (2**127 + 5).to_bytes(16, "big")]),
    binary([b"\x13\x01\x02"]),
    binary([b"\x81\x01"]),
    binary([b"\x8f" + b"\xff" * 16]),
    binary([b"\xa1\x00"]),
    binary([b"\xd1\x01\x00", b"\x51k"]),
    binary([b"\xd2\x01\x02\x03\x04", b"\x51k", b"\x61\x00k", b"\x09", b"\x08"]),
    binary([b"\xd2\x01\x02\x03\x04", b"\x09", b"\x11\x00\x01", b"\x51a", b"\x51b"]),
    binary([b"\xd2\x01\x01\x02\x03", b"\x23" + struct.pack(">d", float("nan")), b"\x51a", b"\x51b"]),
    binary([b"\xd2\x01\x02\x03\x03", b"\x23" + struct.pack(">d", float("nan")),
            b"\x23" + struct.pack(">d", float("nan")), b"\x51a"]),
    binary([b"\x4f\x10\x03abc"]),
    binary([b"\x5f\x11\x00\x02ab"]),
    dumped(["x"]).replace(b"\x00\x00\x00\x00\x00\x00\x01\x01", b"\x00\x00\x00\x00\x00\x00\x02\x01", 1),
    dumped(["x"])[:-1],
    dumped(["x"])[:20],
    b"bplist00",
    binary([b"\x00"], top=1),
    binary([b"\x00"])[:-32] + struct.pack(">6xBBQQQ", 0, 1, 1, 0, 9),
    binary([b"\x09\x00\x00\x00\x08"], offset_size=3),
    binary([b"\xa1\x05"]),
    binary([b"\xa0"], ref_size=0),
    binary([b"\xd1\x00\x00"]),
    binary([b"\xd1\x01\x02", b"\xa0", b"\x00"]),
    binary([b"\x4f"]),
    binary([b"\x4f\x13\x00"]),
    binary([b"\x45abc"]),
    binary([b"\x62\x00a"]),
    binary([b"\x61\xd8\x00"]),
    binary([b"\x52\x80a"]),
    binary([b"\x22\x00"]),
    binary([b"\xc1\x00"]),
    binary([b"\xb0"]),
    binary([b"\x0c"]),
    binary([b"\x70"]),
    binary([b"\x00"])[:-8] + (2**63).to_bytes(8, "big"),
    binary([b"\x09"])[:-32] + struct.pack(">6xBBQQQ", 1, 1, 1, 0, 2**40),
    binary([b"\x09"]).replace(b"\x08\x09", b"\x08\xff", 1),
    binary([b"\xa1" + (i + 1).to_bytes(2, "big") for i in range(100)] + [b"\x09"], ref_size=2, offset_size=4),
    binary([b"\xa1" + (i + 1).to_bytes(2, "big") for i in range(3000)] + [b"\x09"], ref_size=2, offset_size=4),
]


def main_reads(text: str | bytes):
    try:
        return repr(plistlib.loads(text if isinstance(text, bytes) else text.encode()))
    except Exception:  # plistlib refuses a document with several exception types
        return None


@unittest.skipUnless(shutil.which("cargo"), "needs cargo")
class PlistReadsAsPlistlib(ProbeCase):
    package = "saw-utils"
    example = "plist_probe"

    def test_each_document_reads_as_plistlib_reads_it(self):
        self.assertEqual(self.probe(CASES), [main_reads(text) for text in CASES])

    def test_each_binary_document_reads_as_plistlib_reads_it(self):
        expected = [main_reads(raw) for raw in BINARY_CASES]
        self.assertGreater(expected.count(None), 20)
        self.assertEqual(self.probe([{"binary": raw.hex()} for raw in BINARY_CASES]), expected)


if __name__ == "__main__":
    unittest.main()
