"""saw-utils reads XML property lists as `plistlib` reads them: the same values, the same refusals."""
import plistlib
import shutil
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
    plist("<dict><key>a</key>"),
    "<plist><string>a</string></plist>",
    plist("<dict><key>a</key><array><string>x</string><dict><key>b</key><integer>2</integer></dict></array></dict>"),
]


def main_reads(text: str):
    try:
        return repr(plistlib.loads(text.encode()))
    except Exception:  # plistlib refuses a document with several exception types
        return None


@unittest.skipUnless(shutil.which("cargo"), "needs cargo")
class PlistReadsAsPlistlib(ProbeCase):
    package = "saw-utils"
    example = "plist_probe"

    def test_each_document_reads_as_plistlib_reads_it(self):
        self.assertEqual(self.probe(CASES), [main_reads(text) for text in CASES])


if __name__ == "__main__":
    unittest.main()
