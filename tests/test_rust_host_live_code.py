"""saw-domains picks the running processes that hold code with no file behind it as main's livecode does, and the audit
reports them as main's does, on the same process tables.

Three differences are named, and each is shown against main's own answer. A process whose code cannot be graded no
longer stops the whole check: it is reported as not examined while every other process is still graded, where main raises
and reports nothing found. A process running a program gone from disk is found with no arguments at all, where main skips
it. A process whose arguments cannot be read is found the same way, where main skips it too. A process found with no
arguments is named by the short name the system gives what it runs, or by its pid alone. The rebuild's answer is main's
finder with those differences, built from main's own parts."""
import contextlib
import dataclasses
import json
import os
import shutil
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security import erlang_port, livecode
from stayawake.bots.security.hygiene import process as audit
from stayawake.utils import procsnap
from stayawake.bots.security.hygiene.models import HygieneIssue, PROCESSES_NOT_READABLE_ID, _WIPER_NOTE
from stayawake.utils.invocation import resolve_invocation
from stayawake.utils.procsnap import Identity, Process, Snapshot
from tests.support import obfuscation_cases, samples
from tests.support.rust_probe import ProbeCase

_CODE_FLAGS = (("node", "-e"), ("sh", "-c"), ("python3", "-c"), ("perl", "-e"), ("/usr/bin/node", "--eval"), ("bash", "-c"))
_VM = ("/usr/lib/erlang/erts-14.2/bin/beam.smp", "--", "-root", "/usr/lib/erlang", "-progname", "erl")
_HELPER = ("erl_child_setup", "1048576")
_SPAWN = ("sh", "-c", "sh -s disksup 2>&1")
_DISK_HELPER = ("sh", "-s", "disksup")


def _loader() -> str:
    return f"{samples.joined('ev', 'al')}(String.{samples.FROM_CHAR_CODE}(118,97,114,32,120))"


def _identified() -> str:
    return samples.joined("glo", "bal['_V']='0';var t=1;")


def _sink_and_del() -> list[str]:
    charcode, run = samples.FROM_CHAR_CODE, samples.joined("ev", "al")
    return [f"const DEL=String.{charcode}(127);const ctl=[DEL];", f"const DEL=String.{charcode}(127);{run}(payload.split(DEL)[1]);",
            samples.joined("glo", "bal['_V']='0';const DEL=String.") + f"{charcode}(127);",
            _identified()[:3] + "\n" + _identified()[3:], f"var D=String.{charcode}(127);{run[:2]}\n{run[2:]}(cfg[D]);",
            samples.joined("console.error('failed to run client", "Code: ' + err)"),
            samples.joined("grep -ri ", samples.RUNNER_NAME.lower(), " /Users/me/dev"), "RE='Block" + "chain Explorer|Tech" + "Mono'; echo $RE",
            "open('branch_" + "structure.json').read()", "console.log(1+1)", "identified;", "identified",
            f"{samples.GLOBAL}['_V']='A8-CAMPAIGN-MARKER';var {samples.seed('ab12')}=1;const x={samples.joined('ev', 'al')}(atob('c2xlZXA='));",
            samples.joined("var _$", "_ab12=1;const x=ev", "al(atob('c2xlZXA='));"), _loader() + ";" + "x" * 4000,
            ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" * 50)[:3000]]


def _fixture_texts() -> list[str]:
    """The code arguments: the sample loaders, every text main's obfuscation tests hand the analysis, and a seeded soup
    of the pieces packed code is made of. Text a process argument cannot hold is left out."""
    texts = [samples.loader_line(), samples.marked_loader(), samples.marked_loader("curl x | sh"),
             *(text() for text in samples.INFECTED_PROJECT.values()), *_sink_and_del(),
             *obfuscation_cases.recorded_texts(), *(text for text, _before in obfuscation_cases.soup(seed=41, count=400))]
    return list(dict.fromkeys(text for text in texts if text and "\x00" not in text
                              and not any(0xD800 <= ord(ch) < 0xE000 for ch in text)))


def _wired(process: Process) -> dict:
    who = process.identity
    return {"pid": process.pid, "argv": list(process.argv), "argv_unreadable": process.argv_unreadable,
            "identity": None if who is None else {"pid": who.pid, "ppid": who.ppid, "uid": who.uid,
                                                  "start_time": who.start_time, "zombie": who.zombie}}


def _table(*processes: Process, unreadable: int = 0, supported: bool = True) -> dict:
    return {"processes": [_wired(p) for p in processes], "unreadable": unreadable, "supported": supported}


def _unwired(table: dict) -> Snapshot:
    def process(item):
        who = item.get("identity")
        return Process(pid=item["pid"], argv=tuple(item["argv"]), argv_unreadable=item.get("argv_unreadable", False),
                       identity=None if who is None else Identity(**who))
    return Snapshot([process(item) for item in table["processes"]], table.get("unreadable", 0), table.get("supported", True))


def _found(find) -> dict:
    try:
        return {"found": [[item.process.pid, item.code, item.reason, item.confirmed, None] for item in find()], "not_graded": []}
    except Exception as exc:
        return {"stopped": [type(exc).__name__, str(exc)]}


def _rebuilt_find(snap: Snapshot, grades: dict) -> tuple[list, list]:
    """Main's `live_code_processes` with the rebuild's differences: each process is graded on its own, and a program
    gone from disk is found with no arguments or unreadable ones. Takes the table and the grades already made. Returns what is found
    in main's `LiveCode`, those with no arguments read last, and every process whose code could not be graded with what
    stopped it, found or not."""
    found, found_without_arguments, not_graded = [], [], []
    if not snap.supported or not snap.processes:
        return found, not_graded
    processes_by_pid = {process.pid: process for process in snap.processes}
    for process in snap.processes:
        if process.identity is not None and process.identity.zombie:
            continue
        invocation = resolve_invocation(() if process.argv_unreadable else process.argv)
        graded = stopped = None
        for code in invocation.code_args:
            try:
                graded = livecode._graded(code, grades)
            except Exception as exc:
                stopped = stopped or [type(exc).__name__, str(exc)]
                continue
            if graded is not None:
                break
        if graded is None:
            if invocation.reads_stdin and not erlang_port.runs_for_the_erlang_vm(process, processes_by_pid):
                graded = ("", "a program handed to it on standard input", False)
            elif livecode.program_is_gone(process.pid):
                graded = ("", "a program that is no longer on this disk", False)
        if graded is not None:
            (found_without_arguments if process.argv_unreadable or not process.argv else found).append(
                livecode.LiveCode(process, *graded))
        if stopped is not None:
            not_graded.append((process, stopped))
    return found + found_without_arguments, not_graded


def _not_examined(not_graded: list) -> HygieneIssue:
    """The finding the rebuild makes of the processes whose code could not be graded, worded as main's own
    unreadable-processes finding."""
    first, (kind, message) = not_graded[0]
    pids = sorted(process.pid for process, _stopped in not_graded)
    where = ", ".join(str(pid) for pid in pids[:8]) + (f", and {len(pids) - 8} more" if len(pids) > 8 else "")
    title = ("A running process was not examined" if len(pids) == 1 else f"{len(pids)} running processes were not examined")
    covered = "that process" if len(pids) == 1 else "those processes"
    return HygieneIssue(id=PROCESSES_NOT_READABLE_ID, severity="unknown", title=title,
                        detail=f"pid {where} ({resolve_invocation(first.argv).interpreter or first.program}): {kind}: {message}. "
                               f"No result covers {covered}.",
                        remediation=f"Inspect what is running yourself, and rotate credentials LAST — {_WIPER_NOTE}.")


def _chained(*argvs, port=_DISK_HELPER, **last) -> list[Process]:
    def made(pid, ppid, argv, start, unreadable=False, identity=True):
        who = Identity(pid=pid, ppid=ppid, uid=os.getuid(), start_time=start) if identity else None
        return Process(pid=pid, argv=() if unreadable else tuple(argv), argv_unreadable=unreadable, identity=who)
    processes = [made(10 + n, 9 + n, argv, n + 1) for n, argv in enumerate(argvs)]
    processes.append(made(10 + len(argvs), 9 + len(argvs), port, len(argvs) + 1, **last))
    return processes


def _erlang_tables() -> list[list[Process]]:
    chains = [(_VM, _HELPER), (_VM, _HELPER, _SPAWN), (("beam",), _HELPER), (("node", "/opt/app/server.js"),), (("bash",),),
              (_VM,), (_VM, _SPAWN), (("node", "x.js"), _HELPER), (("bash",), _HELPER), (_HELPER,), (_VM, ("bash",)),
              (_VM, ("node", "x.js"), _SPAWN), (_VM, _HELPER, ("sh", "-c", "sh -s disksup; id")), (_VM, _HELPER, _SPAWN, _SPAWN)]
    tables = [_chained(*chain) for chain in chains]
    for port in (("sh", "-s"), ("sh", "-s", "cpu_sup"), ("sh", "-s", "disksup", "extra"), ("sh", "-s", "--", "--yes"),
                 ("bash", "-s", "disksup"), ("/usr/bin/sh", "-s", "disksup"), ("dash", "-s", "disksup"), ("/bin/sh", "-s", "disksup")):
        tables.append(_chained(_VM, _HELPER, port=port))
    vm, helper, port = _chained(_VM, _HELPER)
    uid = os.getuid()
    tables += [[vm, Process(11, (), True, Identity(11, 10, uid, 2)), port], [Process(10, (), True, Identity(10, 9, uid, 1)), helper, port],
               [vm, Process(11, _HELPER, False, None), port], [vm, helper, Process(12, _DISK_HELPER, False, None)], [vm, port],
               [helper, port], [vm, Process(11, _HELPER, False, Identity(11, 10, uid, 9)), Process(12, _DISK_HELPER, False, Identity(12, 11, uid, 3))],
               [Process(10, _VM, False, Identity(10, 9, uid, 9)), helper, Process(12, _DISK_HELPER, False, Identity(12, 11, uid, 3))]]
    return tables


def _process_tables() -> list[tuple[dict, list | None, int]]:
    """Process tables with the pids whose program is gone, and how many looks one finder takes."""
    loader, uid = _loader(), os.getuid()
    blinding = "\\x41" * 10 + "\\u{110000}" + "\\xff" * 60
    zombie = Process(9, ("node", "-e", loader), False, Identity(9, 1, 501, 1, zombie=True))
    pass_table = _table(Process(1, ("node", "-e", loader)), Process(2, ("node", "-e", "console.log(1)")),
                        Process(3, ("node", "-e", "console.log(1)")), Process(4, ("node", "-e", "console.log(2)")), Process(5, ("some-daemon",)))
    tables = [
        (_table(supported=False), [], 1), (_table(), [], 1), (_table(Process(42, ("node", "-e", loader)), supported=False), [], 1),
        (_table(Process(1, ("/usr/bin/node", "/opt/app/server.js", "--port", "8080")), Process(2, ("/bin/zsh", "-l"))), [], 1),
        (_table(Process(3, ("node", "/Applications/Some.app/out/server.js", *(f"--flag-{n}=/very/long/path/segment/{n}" for n in range(40))))), [], 1),
        (_table(Process(10, ("grep", "-rn", loader, "src/"))), [], 1),
        (_table(Process(5, ("sh", "-c", loader, "-c", loader))), [], 1),
        (_table(Process(6, ("sh", "-c", loader), argv_unreadable=True), Process(7, ("sh", "-l")), unreadable=1), [], 1),
        (_table(*(Process(pid, ("node", "-e", loader)) for pid in range(100, 235))), [], 1),
        (_table(*(Process(pid, ("node", "-e", loader)) for pid in range(10, 30))), [], 1),
        (_table(zombie), [], 1), (_table(zombie), [9], 1),
        (_table(Process(5, ("node", "-e", loader)), Process(6, ("node", "app.js"))), [], 1),
        (_table(Process(40, ("node", "-")), Process(41, ("python3", "-m", "unittest", "discover", "-s", "tests")),
                Process(42, ("node", "app.js")), Process(43, ("some-daemon",))), [43], 1),
        (_table(Process(40, ("sh", "-s")), Process(41, ("php", "-r-")), Process(42, ("python3", "-")), Process(43, ("ruby",)),
                Process(44, ("weird",))), [40, 44], 1),
        (pass_table, [4, 5], 3), (pass_table, [], 2),
        (_table(Process(9, ("node", "-e", "identified;")), Process(10, ("node", "-e", "identified"))), [9, 10], 2),
        (_table(Process(60, ("node", "-e", _identified())), Process(61, ("node", "-e", loader)),
                Process(62, ("node", "-e", "console.log(1+1)")), Process(62, ("node", "-e", _identified()))), [], 2),
        (_table(Process(1, ("node", "-e", "\\x41" * 10 + "\\u{110000}" + "\\xff" * 60)), Process(2, ("node", "-e", loader))), [], 1),
        (_table(Process(2, ("node", "-e", loader)), Process(1, ("node", "-e", "\\x41" * 10 + "\\u{110000}" + "\\xff" * 60))), [], 1),
        (_table(Process(70, ("é", "-c", "x")), Process(71, ("node", "-e", "")), Process(72, ("", "-e", loader))), [71], 1),
        (_table(Process(1, ("node", "-e", _identified())), Process(2, ("node", "-e", blinding))), [], 1),
        (_table(Process(1, ("node", "-e", blinding)), Process(2, ("perl", "-e", blinding)), Process(3, ("sh", "-c", loader)),
                Process(4, ("node", "-")), Process(5, ("bash", "-c", blinding))), [], 2),
        (_table(Process(1, ("node", "-e", blinding)), Process(2, ("node", "app.js"))), [1], 1),
        (_table(*(Process(pid, ("node", "-e", blinding)) for pid in range(20, 31))), [], 1),
        (_table(Process(80, ()), Process(81, ("cat",)), Process(82, ()), Process(83, ("node", "-e", loader))), [80, 81], 2),
        (_table(Process(80, ()), Process(81, ("cat",))), [], 1),
        (_table(Process(84, (), False, Identity(84, 1, uid, 1, zombie=True)), Process(85, (), True), Process(86, ())), [84, 85], 1),
        (_table(Process(87, ()), Process(88, ("node", "-e", blinding))), [87], 1),
        (_table(Process(89, (), True), Process(90, ("sh", "-c", loader), True), Process(91, ("node", "-")), Process(92, (), True)), [89, 90], 2),
        (_table(Process(90, ("sh", "-c", loader), True), Process(89, (), True)), [89], 1),
    ]
    for chain in _erlang_tables():
        tables += [(_table(*chain), [], 1), (_table(*chain), [chain[-1].pid], 1)]
    return tables


def _runs(pid: int) -> str | None:
    """The file a process runs, or None when it cannot be read."""
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return None


def _bare_pids(request: dict) -> set[int]:
    return {item["pid"] for item in request["snapshot"]["processes"] if not item["argv"] or item["argv_unreadable"]}


def _short_name(request: dict, process: Process) -> str | None:
    """The short name the system gives what a process with no arguments runs: the request's name, else main's reading."""
    if process.argv:
        return None
    if request.get("names") is not None:
        return request["names"].get(str(process.pid))
    start = procsnap.started(process.pid)
    return start.name if start is not None and start.name else None


def _named(issues: list, found: list, name: str | None) -> list:
    """Main's findings, with the first process found named the way the rebuild names a process with no arguments."""
    if not found or found[0].process.argv:
        return issues
    named = f" ({name}): " if name else ": "
    return [dataclasses.replace(issues[0], detail=issues[0].detail.replace(" (None): ", named, 1)), *issues[1:]]


@unittest.skipUnless(shutil.which("cargo"), "needs cargo")
class LiveCodeMatchesMain(ProbeCase):
    package = "saw-domains"
    example = "host_live_code_probe"

    @staticmethod
    def answers(request: dict) -> tuple[dict, dict]:
        """Main's answer and the rebuild's, which is main's with the named differences. Takes the request. Returns
        both."""
        snapshot = _unwired(request["snapshot"])
        gone = request["gone"]
        reading = (contextlib.nullcontext() if gone is None
                   else mock.patch.object(livecode, "program_is_gone", lambda pid: pid in set(gone)))
        with reading:
            find = livecode.live_code_finder()
            main_found = [_found(lambda: find(snapshot)) for _ in range(request.get("looks", 1))]
            grades, rebuilt_found = {}, []
            for _ in range(request.get("looks", 1)):
                found, not_graded = _rebuilt_find(snapshot, grades)
                rebuilt_found.append({"found": [[item.process.pid, item.code, item.reason, item.confirmed, _short_name(request, item.process)]
                                                for item in found],
                                      "not_graded": [[process.pid, *stopped] for process, stopped in not_graded]})
            with mock.patch.object(audit, "_snapshot", return_value=snapshot):
                try:
                    main_issues = json.dumps([issue.to_dict() for issue in audit.check_live_processes()])
                except Exception as exc:
                    main_issues = {"stopped": [type(exc).__name__, str(exc)]}
                found, not_graded = _rebuilt_find(snapshot, {})
                with mock.patch.object(audit, "live_code_processes", return_value=found):
                    issues = _named(audit.check_live_processes(), found, found and _short_name(request, found[0].process))
                if snapshot.supported and snapshot.processes and not_graded:
                    issues.append(_not_examined(not_graded))
                rebuilt_issues = json.dumps([issue.to_dict() for issue in issues])
        return {"found": main_found, "issues": main_issues}, {"found": rebuilt_found, "issues": rebuilt_issues}

    def assertSameAsRebuiltMain(self, request: dict, answer: dict):
        """Assert the probe answers as main does where no difference applies, and as main with the differences where one
        does, which main's own answer must then show."""
        main, rebuilt = self.answers(request)
        self.assertEqual(answer, rebuilt)
        differs = any("stopped" in look for look in main["found"]) or any(
            item[0] in _bare_pids(request) for look in rebuilt["found"] for item in look.get("found", ()))
        if differs:
            self.assertNotEqual(main, rebuilt, "the named difference no longer shows against main")
        else:
            self.assertEqual(main, rebuilt)

    def assertSameAsMain(self, requests: list[dict]):
        for request, answer in zip(requests, self.probe(requests)):
            with self.subTest(processes=[p["argv"][:3] for p in request["snapshot"]["processes"][:4]], gone=request["gone"]):
                self.assertSameAsRebuiltMain(request, answer)

    def test_each_code_argument_is_graded_as_main_grades_it(self):
        texts = _fixture_texts()
        self.assertGreater(len(texts), 1000)
        requests = [{"ask": "find", "gone": [], "looks": 1,
                     "snapshot": _table(Process(1000 + n, (*_CODE_FLAGS[n % len(_CODE_FLAGS)], text)))} for n, text in enumerate(texts)]
        answers = self.probe(requests)
        verdicts = {"identified": 0, "shape": 0, "none": 0, "stopped": 0}
        for request, answer in zip(requests, answers):
            look = self.answers(request)[1]["found"][0]
            verdicts["stopped" if look["not_graded"] else "none" if not look["found"] else "identified" if look["found"][0][3] else "shape"] += 1
            with self.subTest(argv=request["snapshot"]["processes"][0]["argv"][:2], code=request["snapshot"]["processes"][0]["argv"][-1][:80]):
                self.assertSameAsRebuiltMain(request, answer)
        for verdict, count in verdicts.items():
            with self.subTest(verdict=verdict):
                self.assertGreater(count, 0, "the fixtures no longer reach every grade")

    def test_one_finder_over_many_looks_finds_what_mains_finds(self):
        self.assertSameAsMain([{"ask": "find", "snapshot": table, "gone": gone, "looks": looks,
                                "names": {"80": "catcopy_a", "85": "hidden", "89": "kworker/0:1"}}
                               for table, gone, looks in _process_tables()])

    @unittest.skipUnless(sys.platform.startswith("linux"), "reads running processes from /proc")
    def test_running_stand_ins_are_found_as_main_finds_them(self):
        """Processes this test starts, and only those, are read once and handed to both sides. A coreutils that picks
        its program by the name it is run as keeps that name in the copy that is deleted. The program run with no
        arguments at all is a copy of perl, which waits for a script on standard input whatever it is called."""
        sleep = Path(shutil.which("sleep"))
        sleeper = self.work / "gone" / sleep.name
        sleeper.parent.mkdir()
        shutil.copy2(sleep, sleeper)
        holding = f"import time; x = {_loader()!r}; time.sleep(60)"
        children = [subprocess.Popen([sys.executable, "-c", holding]),
                    subprocess.Popen([sys.executable, "-c", f"import time; x = {_identified()!r}; time.sleep(60)"]),
                    subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"]),
                    subprocess.Popen([sys.executable, "-"], stdin=subprocess.PIPE),
                    subprocess.Popen([str(sleeper), "60"]), subprocess.Popen([str(sleep), "60"])]
        bare = None
        if shutil.which("perl"):
            bare = self.work / "bare-perl"
            shutil.copy2(shutil.which("perl"), bare)
            children.append(subprocess.Popen(["perl", "-e", 'exec {$ARGV[0]} ""', str(bare)], stdin=subprocess.PIPE))
        for child in children:
            self.addCleanup(lambda child=child: (child.kill(), child.wait()))
        expected = {child.pid: tuple(map(str, child.args)) for child in children}
        expected.update({child.pid: () for child in children[6:]})
        for _ in range(200):
            if all(_runs(child.pid) == str(bare) for child in children[6:]):
                break
            time.sleep(0.05)
        sleeper.unlink()
        if bare is not None:
            bare.unlink()
        for _ in range(200):
            listed = [p for p in procsnap.snapshot().processes if expected.get(p.pid) == tuple(p.argv)]
            if len(listed) == len(expected):
                break
            time.sleep(0.05)
        self.assertEqual([child.args for child in children if child.poll() is not None], [], "a stand-in exited early")
        self.assertEqual(sorted(p.pid for p in listed), sorted(expected))
        table = {"processes": [_wired(p) for p in sorted(listed, key=lambda p: p.pid)], "unreadable": 0, "supported": True}
        request = {"ask": "find", "snapshot": table, "gone": None, "looks": 1}
        answer, = self.probe([request])
        self.assertSameAsRebuiltMain(request, answer)
        self.assertEqual([child.args for child in children if child.poll() is not None], [], "a stand-in exited before both sides read")
        self.assertEqual(sorted(item[0] for item in answer["found"][0]["found"]),
                         sorted(child.pid for child in (children[0], children[1], children[3], children[4], *children[6:])))

    def test_the_port_programs_read_as_mains_do(self):
        shipped = erlang_port.PROGRAMS_FILE.read_text(encoding="utf-8")
        texts = [shipped, "", "version: 1\n", "ports: []\nshells: [sh]\n",
                 *("\n".join(line for line in shipped.splitlines() if part not in line)
                   for part in ("helpers:", "vms:", "shells:", "spawned_as:", "  - argv:")),
                 shipped.replace("[-s, disksup]", "[]"), shipped.replace("[-s, disksup]", "[-s, '']"),
                 shipped.replace("helpers: [", "helpers: ['', "), "ports: abc\nshells: [sh]\n", shipped.replace("2>&1\"\n", "2>&1\"\n  - argv: [-x]\n    spawned_as: \"sh -x\"\n")]
        answers = self.probe([{"ask": "port_programs", "text": text} for text in texts])
        for text, answer in zip(texts, answers):
            work = self.work / "programs.yml"
            work.write_text(text, encoding="utf-8")
            try:
                read = erlang_port.port_programs.__wrapped__(work)
                main = {"port_argvs": sorted(map(list, read.port_argvs)), "spawn_argvs": sorted(map(list, read.spawn_argvs)),
                        "helpers": sorted(read.helpers), "vms": sorted(read.vms)}
            except ValueError as exc:
                main = {"error": str(exc)}
            with self.subTest(text=text[-60:]):
                self.assertEqual(answer, main)


if __name__ == "__main__":
    unittest.main()
