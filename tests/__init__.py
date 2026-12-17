import atexit as _atexit
import sys as _sys

from tests.support import isolation as _isolation

_isolation.install()

from stayawake.lib.git import allowlist as _git_allowlist  # noqa: E402
from stayawake.utils import scratch as _scratch  # noqa: E402

_git_allowlist.RAISE_ON_REFUSAL = True


def _release_scratch() -> None:
    """Release main's scratch for this test process, saying on standard error what stays behind."""
    for reason in _scratch.release():
        print(f"saw-run left behind: {reason}", file=_sys.stderr)


_atexit.register(_release_scratch)
