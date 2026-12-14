"""saw-utils turns HTML character references into characters as Python's `html.unescape` does: every
HTML5 named reference with and without its `;`, the longest known name at the front of an unknown
one, and numeric references with HTML's replacements and dropped code points. The data file comes
from the running Python."""
import html
from html.entities import html5

from tests.support.html_entities import DATA_FILE, render
from tests.support.rust_probe import ProbeCase

CASES = [
    "no references", "&", "&;", "& amp;", "&amp", "&amp;", "&AMP", "&amp;x", "&ampx", "&copy", "&copyright", "&notin;",
    "&notit;", "&notin", "&AElig", "&AEligx;", "&a", "&ab;", "&xyz;", "&#", "&#;", "&#x", "&#x;", "&#X41", "&#65",
    "&#65;", "&#0;", "&#13;", "&#128;", "&#x80;", "&#x9F;", "&#1;", "&#11;", "&#x7f;", "&#xFDD0;", "&#xFFFE;",
    "&#xD800;", "&#xDFFF;", "&#1114111;", "&#1114112;", "&#99999999999999999999999;", "&#x110000;", "&#٣;",
    "a&amp;b&lt;c&gt;d", "&&amp;", "&#&#65;", "&" + "a" * 40 + ";", "&" + "a" * 31 + "lt;", "&lt" + "a" * 40,
    "&NewLine;", "&Tab;x", "&amp\r;", "&nbsp&nbsp;", "&é;", "&gté", "&&&", "tail &am",
]


class HtmlTextMatchesPython(ProbeCase):
    package = "saw-utils"
    example = "html_text_probe"

    def test_references_unescape_as_python_does(self):
        texts = CASES + [f"&{name}" for name in sorted(html5)] + [f"x&{name}y" for name in sorted(html5)]
        for text, answer in zip(texts, self.probe(texts)):
            with self.subTest(text=text):
                self.assertEqual(answer, html.unescape(text))

    def test_every_numeric_reference_below_the_surrogates(self):
        texts = [f"&#{code};" for code in range(0, 0x3000)] + [f"&#x{code:x}" for code in range(0xFDC0, 0x10000)]
        for text, answer in zip(texts, self.probe(texts)):
            with self.subTest(text=text):
                self.assertEqual(answer, html.unescape(text))

    def test_the_data_file_is_what_python_writes(self):
        written, kept = render().splitlines(), DATA_FILE.read_text(encoding="utf-8").splitlines()
        self.assertEqual(written[2:], kept[2:])
