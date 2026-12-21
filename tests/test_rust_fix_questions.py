"""The questions `saw fix` puts, asked of main and of the Rust: whether a file's bytes are withheld, and what a terminal
or a program is shown for each question kind and what the typed answer comes to."""
import io
import re
import shutil
import unittest

from stayawake.bots.security.pr.resolve import ArrivedFile, DeliveryQuestion, DependencyQuestion, UncertainItem
from stayawake.cli.resolve.ask import ask_delivery, ask_dependency, ask_resolution
from stayawake.cli.resolve.jsonl import ask_json
from stayawake.cli.resolve.render import content_withheld
from tests.support.rust_probe import ProbeCase

QUESTION_ID = re.compile(r'"id": "[0-9a-f]{32}"')
FILE = {"path": "src/util.js", "category": "code-loader", "signature_id": "sig", "description": "a loader",
        "preview": list(b"line one\nline two\n"), "introduced_by": "", "arrived_with_removed": [], "confirmed": False,
        "restore_candidate": None, "restore_source": "", "keep_content": False, "origin_unread": False, "commit": "",
        "restore_commit": ""}
DELIVERY = {"commit": "a" * 40, "date": "2026-01-02T03:04:05+00:00", "subject": "add helpers", "removing": ["postcss.config.mjs"],
            "files": [["src/b.js", "1" * 40], ["src/a.js", "2" * 40], ["top.js", "3" * 40], ["lib/x/c.js", "4" * 40]],
            "changed": ["package.json"], "recorded": False, "known_as": [], "named_by": [["src/a.js", 2], ["top.js", 0]]}
PACKAGE = {"name": "evil", "versions": ["1.0.0", "1.0.1"], "declared_in": ["package.json"], "proposed": [["package.json", "{}\n"]]}


def file_item(fields: dict) -> UncertainItem:
    values = {**fields, "preview": bytes(fields["preview"]), "arrived_with_removed": tuple(fields["arrived_with_removed"])}
    values["restore_candidate"] = tuple(fields["restore_candidate"]) if fields["restore_candidate"] else None
    return UncertainItem(**values)


def main_question(kind: str, fields: dict):
    if kind == "file":
        return file_item(fields)
    if kind == "delivery":
        return DeliveryQuestion(fields["commit"], fields["date"], fields["subject"], tuple(fields["removing"]),
                                tuple(ArrivedFile(p, b) for p, b in fields["files"]), tuple(fields["changed"]),
                                fields["recorded"], tuple(fields["known_as"]), tuple(tuple(n) for n in fields["named_by"]))
    return DependencyQuestion(fields["name"], tuple(fields["versions"]), tuple(fields["declared_in"]),
                              tuple(tuple(p) for p in fields["proposed"]))


def main_answer(answer) -> dict:
    if hasattr(answer, "supply"):
        return {"action": answer.action, "restore": list(answer.restore) if answer.restore else None,
                "supply": list(answer.supply) if answer.supply is not None else None}
    if hasattr(answer, "chosen"):
        return {"action": answer.action, "chosen": list(answer.chosen)}
    return {"action": answer.action}


def main_reply(request: dict):
    if request["op"] == "withheld":
        return content_withheld(file_item(request["question"]))
    question = main_question(request["kind"], request["question"])
    typed, said = io.StringIO(request["typed"]), io.StringIO()
    if request["op"] == "jsonl":
        answer = ask_json(question, stdin=typed, stderr=said)
    else:
        ask = {"file": ask_resolution, "delivery": ask_delivery, "package": ask_dependency}[request["kind"]]
        answer = ask(question, stdin=typed, stderr=said)
    return {"said": said.getvalue(), "answer": main_answer(answer)}


def set_aside(reply):
    return {**reply, "said": QUESTION_ID.sub('"id": "<id>"', reply["said"])} if isinstance(reply, dict) else reply


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class FixQuestionsMatchMain(ProbeCase):
    package = "saw-cli"
    example = "fix_questions_probe"
    maxDiff = None

    def compared(self, requests: list[dict]) -> None:
        rust = self.probe(requests)
        for request, theirs in zip(requests, rust):
            with self.subTest(request=request):
                self.assertEqual(set_aside(main_reply(request)), set_aside(theirs))

    def test_bytes_are_withheld_as_main_withholds_them(self):
        texts = {"ordinary": "hello\nworld\n", "format": "​" * 4 + "ab", "bidi": "a‮b⁦c⁩",
                 "private use": "x", "unassigned": "͸͹a", "few format": "abcdefgh​i",
                 "tabs and lines": "\t\n\r\t\n\ra", "line separators": "  abc"}
        previews = [list(text.encode()) for text in texts.values()] + [[], [0, 65], [0xff, 0xfe, 65], list(b"x" * 5000)]
        requests = [{"op": "withheld", "question": {**FILE, "preview": preview}} for preview in previews]
        requests.append({"op": "withheld", "question": {**FILE, "category": "fake-font"}})
        self.compared(requests)

    def test_a_terminal_shows_and_reads_a_file_question_as_main_does(self):
        replacement = self.work / "clean.js"
        replacement.write_bytes(b"clean\n")
        restorable = {**FILE, "restore_candidate": ["100644", "b" * 40], "restore_source": "abc123", "confirmed": True,
                      "introduced_by": "abc123", "arrived_with_removed": ["a.js", "b.js"]}
        long = {**FILE, "keep_content": True, "origin_unread": True, "preview": list(("x\n" * 30).encode())}
        requests = [{"op": "terminal", "kind": "file", "question": question, "typed": typed} for question, typed in [
            (FILE, "remove\n"), (FILE, "bogus\nre\nsu\n"), (FILE, ""), (restorable, "restore\n"), (restorable, "\n"),
            (long, f"supply\n{replacement}\n"), (long, "supply\n/nowhere\nsupply\n"), ({**FILE, "preview": [0, 1]}, "k\n")]]
        self.compared(requests)

    def test_a_terminal_shows_and_reads_a_delivery_question_as_main_does(self):
        many = {**DELIVERY, "files": [[f"d{at}/f.js", f"{at:040d}"] for at in range(22)], "recorded": True,
                "changed": [f"c{at}" for at in range(10)]}
        clash = {**DELIVERY, "files": [["a .js", "1" * 40], ["a .js", "2" * 40]]}
        requests = [{"op": "terminal", "kind": "delivery", "question": question, "typed": typed} for question, typed in [
            (DELIVERY, "1\nyes\n"), (DELIVERY, "all\nno\n"), (DELIVERY, "y\n9\n1.1\nyes\n"), (DELIVERY, "\n"),
            (DELIVERY, ""), (DELIVERY, "2.1, 3\nmaybe\nmaybe\nmaybe\n"), (DELIVERY, "y\ny\ny\n"), (many, "all\nyes\n"),
            (clash, "1\nyes\n")]]
        self.compared(requests)

    def test_a_terminal_shows_and_reads_a_package_question_as_main_does(self):
        spread = {**PACKAGE, "declared_in": [f"p{at}/package.json" for at in range(7)], "versions": []}
        requests = [{"op": "terminal", "kind": "package", "question": question, "typed": typed} for question, typed in [
            (PACKAGE, "yes\n"), (PACKAGE, "\n"), (PACKAGE, "maybe\nY\nmaybe\n"), (PACKAGE, ""), (spread, "no\n")]]
        self.compared(requests)

    def test_a_program_is_asked_a_file_question_as_main_asks_it(self):
        replacement = self.work / "clean.js"
        replacement.write_bytes(b"clean\n")
        restorable = {**FILE, "restore_candidate": ["100644", "b" * 40], "restore_commit": "c" * 40, "keep_content": True}
        requests = [{"op": "jsonl", "kind": "file", "question": question, "typed": typed} for question, typed in [
            (FILE, ""), (restorable, '{"id": "x", "action": "remove"}\n'), ({**FILE, "preview": [0]}, "not json\n"),
            (restorable, '{"action": "restore"}\n'), ({**FILE, "commit": "d" * 40, "introduced_by": "d" * 12}, "")]]
        self.compared(requests)


if __name__ == "__main__":
    unittest.main()
