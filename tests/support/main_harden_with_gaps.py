"""Runs main's `saw` with the steps of `saw harden` still to be rebuilt in Rust answered like the Rust
answers them. It stops no process and leaves the git hooks, `saw watch` and the watcher alone."""
import runpy
import sys
import types

from stayawake.bots.security import harden, schedule
from stayawake.cli.commands import harden as command


def _not_rebuilt():
    raise RuntimeError("not rebuilt in Rust yet")


def left_running():
    """What the Rust's stop answers: the live code found left running, unidentified."""
    return types.SimpleNamespace(finished=False, matched=False, survived=False, frozen_left=False, refused=False,
                                 cannot_reach_the_machines_root=False, asking="", left_unidentified=True, quiet=True)


def watch_left_in_place():
    """What the Rust's take-back of `saw watch` answers: nothing to remove where its item is absent."""
    return schedule.NOTHING_TO_REMOVE if schedule.verdict(schedule.item_path()) == schedule.ABSENT else schedule.ALTERED


GAPS = {"stop": left_running, "settle_hooks": _not_rebuilt, "schedule_pass": _not_rebuilt,
        "altered": lambda: False, "saw_runs": lambda: True}


def main(argv):
    harden.run.__kwdefaults__.update(GAPS)
    harden.take_back.__kwdefaults__.update(unschedule=watch_left_in_place)
    command._watcher_counted = lambda: None
    sys.argv = ["saw", *argv]
    runpy.run_module("stayawake", run_name="__main__")


if __name__ == "__main__":
    main(sys.argv[1:])
