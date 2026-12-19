"""Compares the two sides' answers after a step, field by field, and words each difference in a
unified diff naming the row, the step and the field."""
import difflib
import json


def as_lines(value) -> list:
    """Lay a value out in lines: a text unchanged, any other value in indented JSON."""
    text = value if isinstance(value, str) else json.dumps(value, indent=2, ensure_ascii=True, sort_keys=True)
    return text.splitlines(keepends=False) or [""]


def differences(row_name: str, step: int, argv: tuple, main: dict, rust: dict) -> list:
    """Word each field the two sides answer differently. Returns one diff per such field."""
    worded = []
    for field in main:
        if main[field] == rust[field]:
            continue
        diff = difflib.unified_diff(as_lines(main[field]), as_lines(rust[field]), "main", "rust", lineterm="", n=3)
        worded.append(f"row {row_name!r}, step {step} (saw {' '.join(map(str, argv))}), field {field!r}:\n"
                      + "\n".join(diff))
    return worded
