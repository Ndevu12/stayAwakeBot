"""Sets aside the values that differ between the two sandboxes on every run, and the volatile values
a row names."""
# Always: the sandbox root, random temporary names (`tmp` and 8 characters, and the first name in the
# sandbox's temporary folder), dates (ISO-8601 text, and the value of any `at` or `*_at` key), and
# a spinner's frames, keeping the line wipe each spinner ends with.
# When a row asks: object ids, git's commit dates, a live board's frames that only its ticks draw (a
# redraw that changes nothing, one erased while targets were still starting, the all-done frame its close
# erases) and the order it lists running targets in, a key's value, a pattern.
import re

ISO_DATE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?")
OBJECT_ID = re.compile(r"\b(?:[0-9a-f]{64}|[0-9a-f]{40})\b")
COMMIT_DATE = re.compile(r"\b\d{9,10} [+-]\d{4}\b")
TEMPORARY_NAME = re.compile(r"(<root>/tmp/)[^/\s\"']+")
RANDOM_NAME = re.compile(r"\btmp[a-z0-9_]{8}\b")
SPINNER_FRAME = re.compile("\r\x1b\\[K[⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏] [^\r\n]*")
UNCHANGED_REDRAWS = re.compile(r"(\x1b\[J[^\r\n]*(?:\r\n[^\r\n\x1b][^\r\n]*)*\r)(?:\x1b\[\d+A\1)+")
ERASED_STARTING_FRAMES = re.compile(r"(?:[^\r\n]* repos — 0 done · \d+ running[^\r\n]*(?:\r\n  [^\r\n]*)*\r(?:\x1b\[\d+A)?\x1b\[J)+"
                                    r"(?=[^\r\n]* repos — 0 done · \d+ running)")
ERASED_ALL_DONE_FRAMES = re.compile(r"(?:[^\r\n]*?(\d+) repos — \1 done · 0 running[^\r\n]*\r\x1b\[J)+")
RUNNING_TARGETS = re.compile(r"(?<= running)([^\r\n]*)((?:\r\n  [^\r\n]*)+)(?=\r)")
SET_ASIDE = "<set aside>"


class Normaliser:
    """Sets aside one side's volatile values. Takes the side's sandbox root and the row's names."""

    def __init__(self, root, names: tuple):
        self.roots = sorted({str(root), str(root.resolve())}, key=len, reverse=True)
        self.object_ids = "object_ids" in names
        self.commit_dates = "commit_dates" in names
        self.board_ticks = "board_ticks" in names
        self.keys = {name.split(":", 1)[1] for name in names if name.startswith("key:")}
        self.patterns = [re.compile(name.split(":", 1)[1]) for name in names if name.startswith("pattern:")]

    def __call__(self, value, key: str = ""):
        if key in self.keys:
            return SET_ASIDE
        if key == "at" or key.endswith("_at"):
            return "<date>" if value is not None else None
        if isinstance(value, dict):
            return {self.text(name) if isinstance(name, str) else name: self(item, str(name))
                    for name, item in value.items()}
        if isinstance(value, list):
            return [self(item) for item in value]
        return self.text(value) if isinstance(value, str) else value

    def text(self, value: str) -> str:
        """Set aside the volatile parts of one text."""
        for root in self.roots:
            value = value.replace(root, "<root>")
        value = RANDOM_NAME.sub("tmp<random>", TEMPORARY_NAME.sub(r"\1<temporary>", value))
        value = ISO_DATE.sub("<date>", value)
        value = SPINNER_FRAME.sub("", value)
        if self.object_ids:
            value = OBJECT_ID.sub("<id>", value)
        if self.commit_dates:
            value = COMMIT_DATE.sub("<when>", value)
        for pattern in self.patterns:
            value = pattern.sub(SET_ASIDE, value)
        if self.board_ticks:
            value = ERASED_STARTING_FRAMES.sub("", UNCHANGED_REDRAWS.sub(r"\1", value))
            value = ERASED_ALL_DONE_FRAMES.sub("", value)
            value = RUNNING_TARGETS.sub(lambda frame: frame[1] + "".join(sorted(re.findall(r"\r\n[^\r\n]*", frame[2]))), value)
        return value
