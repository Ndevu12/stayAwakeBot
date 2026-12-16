"""Runs main's `saw` with the steps of `saw harden` still to be rebuilt in Rust answered like the Rust
answers them: saw's git hooks are left alone. Taking back a `saw watch` item that cannot be looked at
leaves it in place, as the Rust does, where main counts it as nothing to remove."""
import os
import runpy
import sys

from stayawake.bots.security import harden, schedule


def _not_rebuilt():
    raise RuntimeError("not rebuilt in Rust yet")


def take_back_unless_unreadable():
    """Take `saw watch` back as main does, leaving in place an item that cannot be looked at."""
    try:
        os.lstat(schedule.item_path())
    except FileNotFoundError:
        pass
    except OSError:
        return schedule.UNREADABLE
    return schedule.take_back()


GAPS = {"settle_hooks": _not_rebuilt, "altered": lambda: False, "saw_runs": lambda: True}


def main(argv):
    harden.run.__kwdefaults__.update(GAPS)
    harden.take_back.__kwdefaults__.update(unschedule=take_back_unless_unreadable)
    sys.argv = ["saw", *argv]
    runpy.run_module("stayawake", run_name="__main__")


if __name__ == "__main__":
    main(sys.argv[1:])
