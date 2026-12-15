"""Main's findings in the form the matcher probe answers with, and a line of packed code for the matchers to find."""
import json
import random
import re

_LONE_SURROGATE = re.compile("[\ud800-\udfff]")


_PACKED_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=;(){}[]._$,!"


def packed_line(seed: int = 7, length: int = 600) -> str:
    """Write a line of packed code: long, dense, unbroken and random, as a packer leaves it. Takes the seed and the
    length. Returns the line."""
    chance = random.Random(seed)
    return "".join(chance.choice(_PACKED_ALPHABET) for _ in range(length))


PACKED = packed_line()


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


_MAGIC_EXTS = (".woff2", ".woff", ".ttf", ".otf", ".eot", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".wasm",
               ".pdf")


def _hex(raw):
    return None if raw is None else raw.hex()


def snapshot(target) -> dict:
    """Read a target the way the matcher probe takes it. Takes the target. Returns its files, texts, bytes and
    source windows."""
    files = list(target.iter_files())
    reads = {rel: {str(limit): _hex(target.read_bytes(rel, limit=limit)) for limit in (512, 1_000_001)}
             for rel in files if rel.lower().endswith(_MAGIC_EXTS)}
    return {"files": files, "texts": {rel: target.read_text(rel) for rel in files}, "bytes": reads,
            "windows": {rel: [list(window) for window in target.read_source_windows(rel)] for rel in files}}
