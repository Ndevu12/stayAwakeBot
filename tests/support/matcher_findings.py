"""Main's findings in the form the matcher probe answers with, and the stand-in for main's packed-code analysis."""
import json
import re
from types import SimpleNamespace

_LONE_SURROGATE = re.compile("[\ud800-\udfff]")


def stand_in_analysis(text: str, ext: str, constructs_only: bool = False):
    """Stand in for main's packed-code analysis. Takes the text, its extension and whether only constructs count.
    Returns a verdict for text holding PACKED, else None."""
    return SimpleNamespace(reason=f"stand-in packed {ext} constructs_only={constructs_only}") if "PACKED" in text else None


def written(found: list) -> list:
    """Write findings in the probe's form. Takes them. Returns them as JSON values."""
    return [_shown(finding) for finding in json.loads(json.dumps([dict(f.to_dict(), matched_text=f.matched_text) for f in found]))]


def written_as_json(found: list) -> list:
    """Write findings as main's report writes each: its JSON text, each lone surrogate of a path or evidence written
    as main's JSON library escapes it, beside the text its signature matched. Takes them. Returns them."""
    return [{"json": json.dumps(f.to_dict()), "matched_text": f.matched_text} for f in found]


def _shown(finding: dict) -> dict:
    """Write each lone surrogate of a finding's evidence as U+FFFD. Takes the finding. Returns it."""
    if finding.get("evidence"):
        finding["evidence"] = _LONE_SURROGATE.sub("�", finding["evidence"])
    return finding
